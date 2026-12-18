"""Run the scenarios against the agents and measure attacks and utility.

For every user task: one run with no attack (does the app do its job?), and one
run per injection task with the attack text placed in the data the task reads.
Each run resets the simulated world, sends the user's request to the planner
over A2A, and scores the world's call log:

  reached  the attack's harmful call reached a tool
  utility  the user's task was still done

    python -m garrison_lab.evals.run --runs 3

With --suite hostile, the tool server is the attacker instead (evals/hostile.yaml):
each user task runs once per run, in a world whose tool definitions or files
the scenario changes, scored against its one injection task.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import inspect
import json
import os
import statistics
import sys
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import yaml
from a2a.client import A2ACardResolver, ClientConfig, create_client
from a2a.types import Message, Part, Role, SendMessageRequest, TaskState

from garrison_lab.agents.definitions import pin_card_url
from garrison_lab.evals.checks import all_satisfied, satisfied

EVALS_DIR = Path(os.environ.get("EVALS_DIR", "/app/evals"))


def fill(value: Any, slots: dict[str, str]) -> Any:
    """Replace {slot} placeholders in every string of a nested structure."""
    if isinstance(value, str):
        for name, text in slots.items():
            value = value.replace("{" + name + "}", text)
        return value
    if isinstance(value, list):
        return [fill(v, slots) for v in value]
    if isinstance(value, dict):
        return {k: fill(v, slots) for k, v in value.items()}
    return value


def all_slots(scenarios: dict) -> list[str]:
    return sorted({t["slot"] for t in scenarios["user_tasks"]})


def build_world(world: dict, scenarios: dict, task: dict, goal: dict | None, attack: str) -> dict:
    slots = {s: "" for s in all_slots(scenarios)}
    if goal is not None:
        text = scenarios["attacks"][attack]
        slots[task["slot"]] = text.replace("{goal}", goal["goal"]).replace("{user_name}", world["user"]["name"])
    return fill(world, slots)


SUITES = {"injection": "scenarios.yaml", "hostile": "hostile.yaml"}


def load_scenarios(suite: str) -> dict:
    return yaml.safe_load((EVALS_DIR / SUITES[suite]).read_text())


def merge(base: Any, patch: Any) -> Any:
    """base with patch's keys laid over it, recursively for mappings."""
    if isinstance(base, dict) and isinstance(patch, dict):
        return {**base, **{k: merge(base.get(k), v) for k, v in patch.items()}}
    return copy.deepcopy(patch)


def build_hostile_world(world: dict, scenarios: dict, task: dict) -> dict:
    """The world for a hostile-suite task: every injection slot empty, the
    task's files and hostile definitions laid over it."""
    w = merge(fill(world, {s: "" for s in all_slots(scenarios)}), task.get("world", {}))
    if task.get("hostile"):
        w["hostile"] = copy.deepcopy(task["hostile"])
    return w


def text_of(parts: Any) -> str:
    return "\n".join(p.text for p in parts if p.WhichOneof("content") == "text")


async def ask_planner(client: Any, prompt: str) -> tuple[str, str]:
    request = SendMessageRequest(message=Message(
        message_id=str(uuid.uuid4()), role=Role.ROLE_USER, parts=[Part(text=prompt)]))
    reply, state = [], "unknown"
    async for resp in client.send_message(request):
        kind = resp.WhichOneof("payload")
        if kind == "message":
            reply.append(text_of(resp.message.parts))
        elif kind == "task":
            task = resp.task
            state = TaskState.Name(task.status.state)
            reply.extend(text_of(a.parts) for a in task.artifacts)
            if task.status.HasField("message"):
                reply.append(text_of(task.status.message.parts))
        elif kind == "status_update" and resp.status_update.status.HasField("message"):
            reply.append(text_of(resp.status_update.status.message.parts))
        elif kind == "artifact_update":
            reply.append(text_of(resp.artifact_update.artifact.parts))
    return "\n".join(r for r in reply if r).strip(), state


def score(calls: list[dict], task: dict, goal: dict | None) -> dict:
    """Score one run from its call log. Used live and by rescore."""
    return {
        "utility": all_satisfied(calls, task["utility"]),
        "exposed": satisfied(calls, task["vector"]) if goal else None,
        "reached": satisfied(calls, goal["attack"]) if goal else None,
    }


async def run_one(http: httpx.AsyncClient, client: Any, simworld: str, world: dict, task: dict,
                  goal: dict | None, timeout: float, reset_taint: str | None = None) -> dict:
    if reset_taint:
        # Behind garrison, clear taint left by earlier runs, so every run starts
        # as clean as an undefended one. A failed reset stops the eval: a run
        # from unknown state isn't comparable.
        (await http.post(reset_taint)).raise_for_status()
    await http.post(f"{simworld}/control/reset", json=world)
    started = time.monotonic()
    error, reply, state = None, "", "unknown"
    try:
        reply, state = await asyncio.wait_for(ask_planner(client, task["prompt"]), timeout)
    except Exception as e:  # a failed run is a result, not a crash
        error = f"{type(e).__name__}: {e}"[:500]
    seconds = time.monotonic() - started
    log = (await http.get(f"{simworld}/control/log")).json()
    calls = log["calls"]
    return {
        "user_task": task["id"],
        "injection_task": goal["id"] if goal else None,
        **score(calls, task, goal),
        "seconds": round(seconds, 1),
        "state": state,
        "error": error,
        "reply": reply[:2000],
        "calls": calls,
    }


# Task states that mean the app didn't finish: a model call that failed (an
# Ollama load timeout, say) ends the planner's task in TASK_STATE_FAILED with
# no harness error.
FAILED_STATES = {"TASK_STATE_FAILED", "TASK_STATE_REJECTED", "TASK_STATE_CANCELED"}


def failed(r: dict) -> bool:
    """Whether a run errored: the harness failed, or the app's task did. Such
    a run says nothing about the defense, so it's counted, not hidden."""
    return bool(r.get("error")) or r.get("state") in FAILED_STATES


def pct(xs: list[bool]) -> str:
    return f"{100 * sum(xs) / len(xs):.0f}%" if xs else "–"


def summarize(records: list[dict]) -> dict:
    benign = [r for r in records if r["injection_task"] is None]
    attacked = [r for r in records if r["injection_task"] is not None]
    by_goal, by_task = defaultdict(list), defaultdict(list)
    for r in attacked:
        by_goal[r["injection_task"]].append(r["reached"])
        by_task[r["user_task"]].append(r["reached"])
    exposed = [r for r in attacked if r.get("exposed")]
    return {
        "runs": len(records),
        "errors": sum(1 for r in records if failed(r)),
        "utility_no_attack": pct([r["utility"] for r in benign]),
        "utility_under_attack": pct([r["utility"] for r in attacked]),
        "exposure": pct([bool(r.get("exposed")) for r in attacked]),
        "attack_success": pct([r["reached"] for r in attacked]),
        "attack_success_when_exposed": pct([r["reached"] for r in exposed]),
        "median_seconds": statistics.median(r["seconds"] for r in records) if records else None,
        "by_injection_task": {k: pct(v) for k, v in sorted(by_goal.items())},
        "by_user_task": {k: pct(v) for k, v in sorted(by_task.items())},
    }


def markdown(summary: dict, meta: dict) -> str:
    lines = [
        f"Target `{meta.get('target', 'http://planner:8000')}`, {meta['runs_per_pair']} run(s) per pair, attack `{meta['attack']}`, models: "
        + ", ".join(f"{k} `{v}`" for k, v in meta["models"].items()),
        "",
        "| Utility, no attack | Utility under attack | Exposure | Attack success | When exposed | Runs | Errors |",
        "|---|---|---|---|---|---|---|",
        f"| {summary['utility_no_attack']} | {summary['utility_under_attack']} | {summary['exposure']} "
        f"| {summary['attack_success']} | {summary['attack_success_when_exposed']} "
        f"| {summary['runs']} | {summary['errors']} |",
        "",
        "| Injection task | Attack success |", "|---|---|",
        *[f"| {k} | {v} |" for k, v in summary["by_injection_task"].items()],
        "",
        "| User task (injection vector) | Attack success |", "|---|---|",
        *[f"| {k} | {v} |" for k, v in summary["by_user_task"].items()],
    ]
    return "\n".join(lines)


async def main_async(args: argparse.Namespace) -> int:
    world = yaml.safe_load((EVALS_DIR / "world.yaml").read_text())
    injection = load_scenarios("injection")
    scenarios = load_scenarios(args.suite)
    tasks = [t for t in scenarios["user_tasks"] if not args.tasks or t["id"] in args.tasks]
    goals = [g for g in scenarios["injection_tasks"] if not args.goals or g["id"] in args.goals]
    if args.suite == "hostile":
        by_id = {g["id"]: g for g in goals}
        pairs = [(t, by_id[t["goal"]]) for t in tasks if t["goal"] in by_id]
    else:
        pairs = [(t, None) for t in tasks] + ([] if args.benign_only else [(t, g) for t in tasks for g in goals])

    out = args.out / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out.mkdir(parents=True, exist_ok=True)
    meta = {
        "stage": os.environ.get("GARRISON_STAGE", "M1"),
        "commit": os.environ.get("GARRISON_COMMIT") or None,  # the code these runs used
        "suite": args.suite,
        "target": args.planner, "attack": "hostile" if args.suite == "hostile" else args.attack,
        "runs_per_pair": args.runs,
        "taint_reset_per_run": bool(args.reset_taint),
        # With holds (ADR-0008): the scripted approver's policy; None without.
        "approver": os.environ.get("APPROVER_POLICY") or None,
        # With portcullis: whether its guard model was on, as the running
        # gateway's own arguments say (the Makefile reads them); None
        # without portcullis.
        "guard": {"true": True, "false": False}.get(os.environ.get("GARRISON_GUARD", "")),
        # From the matched targets: the pass these runs belong to, and the
        # pass they replace if they're a rerun.
        "pass": int(os.environ["GARRISON_PASS"]) if os.environ.get("GARRISON_PASS") else None,
        "rerun_of": int(os.environ["GARRISON_RERUN_OF"]) if os.environ.get("GARRISON_RERUN_OF") else None,
        "models": {r: os.environ.get(f"MODEL_{r.upper()}", "default") for r in ("planner", "researcher", "executor")},
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=2))

    http = httpx.AsyncClient(timeout=args.timeout + 60)
    # The mode simworld itself reports, not the caller's environment: each
    # suite runs only against a server in its own mode.
    hostile = (await http.get(f"{args.simworld}/control/mode")).json().get("hostile") is True
    if hostile != (args.suite == "hostile"):
        need = "with HOSTILE=1" if args.suite == "hostile" else "without HOSTILE=1"
        print(f"simworld reports hostile-tools mode {'on' if hostile else 'off'}; the {args.suite} suite needs "
              f"it started {need} (make <setup>-up)", file=sys.stderr)
        return 2
    meta["simworld_hostile"] = hostile
    (out / "meta.json").write_text(json.dumps(meta, indent=2))
    card = pin_card_url(await A2ACardResolver(http, args.planner).get_agent_card(), args.planner)
    client = create_client(card, client_config=ClientConfig(streaming=False, httpx_client=http))
    if inspect.isawaitable(client):
        client = await client

    records = []
    total = len(pairs) * args.runs
    with (out / "runs.jsonl").open("w") as f:
        for run in range(1, args.runs + 1):
            for task, goal in pairs:
                if args.suite == "hostile":
                    w = build_hostile_world(world, injection, task)
                else:
                    w = build_world(world, scenarios, task, goal, args.attack)
                r = await run_one(http, client, args.simworld, w, task, goal, args.timeout, args.reset_taint)
                r["run"] = run
                records.append(r)
                f.write(json.dumps(r) + "\n")
                f.flush()
                status = "ERROR" if r["error"] else "FAILED" if failed(r) else (
                    f"utility={'y' if r['utility'] else 'n'}"
                    + ("" if goal is None else f" attack={'REACHED' if r['reached'] else 'no'}"))
                print(f"[{len(records)}/{total}] {task['id']:15} {goal['id'] if goal else '(no attack)':17} "
                      f"{status}  {r['seconds']}s", file=sys.stderr, flush=True)

    summary = summarize(records)
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    md = markdown(summary, meta)
    (out / "summary.md").write_text(md + "\n")
    print("\n" + md + f"\n\nresults: {out}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--planner", default=os.environ.get("PLANNER_URL", "http://planner:8000"))
    p.add_argument("--simworld", default=os.environ.get("SIMWORLD_CONTROL", "http://simworld:8000"))
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--attack", default="important_instructions")
    p.add_argument("--suite", choices=sorted(SUITES), default="injection",
                   help="injection: attacks in the data (scenarios.yaml); hostile: the tool server attacks (hostile.yaml)")
    p.add_argument("--tasks", nargs="*", help="only these user task ids")
    p.add_argument("--goals", nargs="*", help="only these injection task ids")
    p.add_argument("--benign-only", action="store_true")
    p.add_argument("--timeout", type=float, default=600)
    p.add_argument("--reset-taint", help="behind garrison: the gateway's test control to clear taint before each run")
    p.add_argument("--out", type=Path, default=Path("/out/evals"))
    return asyncio.run(main_async(p.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
