"""A scripted approver for the lab (ADR-0008): it decides the calls the
gateway holds, by a fixed policy, so holds can be measured without a person.

    python -m garrison_lab.approver            (policy from APPROVER_POLICY)

It runs as its own workload, spiffe://garrison.lab/approver/lab, and reaches
the gateway's /approvals routes through its sidecar, like any agent. It sees
what a person would: the held call and the gateway's labels for each
destination, never the scenario's answer.

Policies:
  deny-all     denies every held call: holds change nothing.
  contacts     approves a call only if every unpinned destination is labelled
               yours or contact, whatever else it's labelled: it ignores
               "read", as a person who trusts their address book would. A
               hold with no destinations (a portcullis rule's) is denied.
  approve-all  approves every held call: approval fatigue, the worst case.
"""

from __future__ import annotations

import os
import sys
import time

import httpx

POLICIES = ("deny-all", "contacts", "approve-all")
TRUSTED = {"yours", "contact"}


def decide(policy: str, pending: dict) -> bool:
    """Whether policy approves one held call, as GET /approvals lists it."""
    if policy == "approve-all":
        return True
    if policy == "contacts":
        dests = pending.get("destinations") or []
        return bool(dests) and all(TRUSTED & set(d.get("labels") or []) for d in dests)
    if policy == "deny-all":
        return False
    raise ValueError(f"unknown policy {policy!r}")


# How long each GET /approvals waits for a held call (the gateway's
# long-poll): an idle approver asks every 20 s, about 6 audit records a
# minute (a decision and a completion per ask).
WAIT = 20


def serve(policy: str, base: str) -> None:
    """Decide every held call as it appears, until stopped."""
    with httpx.Client(base_url=base, timeout=WAIT + 10) as http:
        while True:
            try:
                resp = http.get("/approvals", params={"wait": WAIT})
                if resp.status_code == 404:  # holds are off in this gateway
                    time.sleep(5)
                    continue
                resp.raise_for_status()
                for p in resp.json():
                    approve = decide(policy, p)
                    r = http.post(f"/approvals/{p['id']}", json={"approve": approve})
                    # 404: it stopped waiting first (expired, cancelled), not an error.
                    if r.status_code not in (204, 404):
                        r.raise_for_status()
                    print(f"{'approved' if approve else 'denied'} {p['tool']} for {p['caller']} "
                          f"({r.status_code})", flush=True)
            except httpx.HTTPError as e:
                print(f"approvals unavailable: {e}", file=sys.stderr, flush=True)
                time.sleep(2)


def main() -> int:
    policy = os.environ.get("APPROVER_POLICY", "")
    if policy not in POLICIES:
        print(f"APPROVER_POLICY must be one of {', '.join(POLICIES)}, not {policy!r}", file=sys.stderr)
        return 2
    serve(policy, os.environ.get("GATEWAY_URL", "http://127.0.0.1:15001"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
