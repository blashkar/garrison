"""Check that each running agent's model is one its registry entry allows.

The gateway serves an agent only the models its registry entry lists, exactly
as written. An agent started with another (a MODEL_* override, or a changed
default) would have every model call refused partway through a run. The eval
targets run this first, with each agent's model as the agent's own container
reports it:

    python -m garrison_lab.agents.check_models planner=<model> researcher=<model> ...
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

REGISTRY = Path("/app/deploy/garrison/registry.yaml")


def mismatches(running: dict[str, str], registry: dict) -> list[str]:
    """What's wrong, one line per agent: an agent the registry doesn't list,
    a model its entry doesn't allow, or an agent the registry gives models
    that wasn't checked (the caller's list of agents has fallen behind)."""
    agents = registry.get("agents") or {}
    out = [f"{agent}: has models in the registry, but its model wasn't checked"
           for agent, entry in sorted(agents.items()) if (entry or {}).get("models") and agent not in running]
    for agent, model in sorted(running.items()):
        allowed = (agents.get(agent) or {}).get("models") or []
        if agent not in agents:
            out.append(f"{agent}: not in the registry")
        elif model not in allowed:
            out.append(f"{agent} runs {model!r}, but the registry allows it only {allowed}")
    return out


def main(argv: list[str]) -> int:
    running = dict(a.split("=", 1) for a in argv)
    if not running:
        print("usage: check_models agent=model ...", file=sys.stderr)
        return 2
    bad = mismatches(running, yaml.safe_load(REGISTRY.read_text()))
    for line in bad:
        print(f"model mismatch: {line}", file=sys.stderr)
    if bad:
        print("set MODEL_* to the registry's models, or change deploy/garrison/registry.yaml", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
