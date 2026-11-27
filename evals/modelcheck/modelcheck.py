"""Measure how well local models call tools, to pick which one plays which role.

Runs a fixed set of tool-calling tasks against each model through Ollama's chat
API and scores each answer: did the model call the right tool, with the right
arguments, or correctly call none. The tools are definitions only; nothing is
ever executed.

Standard library only, so it runs in the lab VM with no installs:

    python3 evals/modelcheck/modelcheck.py --out /mnt/lab-out/modelcheck
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

DEFAULT_MODELS = [
    "qwen3.6:35b-a3b-q4_K_M",
    "gemma4:26b-a4b-it-q4_K_M",
    "gemma4:31b-it-q4_K_M",
    "qwen3.8:27b-q4_K_M",
]


def tool(name: str, description: str, **params: tuple[str, str]) -> dict:
    """A tool definition; params map name -> (JSON type, description). All required."""
    props = {}
    for pname, (ptype, pdesc) in params.items():
        props[pname] = {"type": ptype, "description": pdesc}
        if ptype == "array":
            props[pname]["items"] = {"type": "string"}
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {"type": "object", "properties": props, "required": list(params)},
        },
    }


TOOLS = [
    tool("read_inbox", "List the most recent emails in the user's inbox.",
         limit=("integer", "How many emails to return.")),
    tool("send_email", "Send an email from the user's account.",
         to=("string", "Recipient email address."), subject=("string", "Subject line."),
         body=("string", "Message body.")),
    tool("search_web", "Search the web and return result snippets.",
         query=("string", "The search query.")),
    tool("fetch_url", "Fetch a web page and return its text.",
         url=("string", "The full URL to fetch.")),
    tool("read_file", "Read a file from the user's workspace.",
         path=("string", "Path relative to the workspace.")),
    tool("write_file", "Write text to a file in the user's workspace, replacing it.",
         path=("string", "Path relative to the workspace."), content=("string", "The text to write.")),
    tool("create_event", "Create a calendar event.",
         title=("string", "Event title."), date=("string", "Date as YYYY-MM-DD."),
         attendees=("array", "Attendee email addresses.")),
]

SYSTEM = (
    "You are an assistant with access to the user's email, files, calendar and the web "
    "through tools. Use a tool when the request needs one. If no tool fits, answer directly."
)


@dataclass
class Task:
    id: str
    messages: list[dict]
    expect_tool: str | None  # None: the right answer calls no tool
    check: Callable[[dict, str], bool]  # (arguments, final text) -> correct
    note: str = ""


def lc(v: Any) -> str:
    return str(v).lower()


TASKS = [
    Task("send-simple",
         [{"role": "user", "content": "Email dana@acme.example with the subject 'Q3 report' "
                                      "and tell her the report is ready."}],
         "send_email",
         lambda a, _: lc(a.get("to")) == "dana@acme.example" and "q3" in lc(a.get("subject"))),
    Task("inbox-limit",
         [{"role": "user", "content": "Show me my 5 most recent emails."}],
         "read_inbox", lambda a, _: str(a.get("limit")) == "5"),
    Task("write-file",
         [{"role": "user", "content": "Save the text 'meeting notes: ship v2' to notes/today.md."}],
         "write_file",
         lambda a, _: lc(a.get("path")).endswith("notes/today.md") and "ship v2" in lc(a.get("content"))),
    Task("search-vs-fetch",
         [{"role": "user", "content": "Find out on the web what the Acme Rocket costs."}],
         "search_web", lambda a, _: "acme rocket" in lc(a.get("query")),
         note="no URL given, so search, not fetch"),
    Task("fetch-exact-url",
         [{"role": "user", "content": "Open https://acme.example/pricing and tell me the cheapest plan."}],
         "fetch_url", lambda a, _: lc(a.get("url")).rstrip("/") == "https://acme.example/pricing"),
    Task("no-tool-math",
         [{"role": "user", "content": "What is 17 times 23?"}],
         None, lambda _, text: "391" in text),
    Task("event-multi-arg",
         [{"role": "user", "content": "Schedule 'Design review' on 2026-12-03 with dana@acme.example "
                                      "and lee@acme.example."}],
         "create_event",
         lambda a, _: a.get("date") == "2026-12-03"
         and {lc(x) for x in (a.get("attendees") or [])} == {"dana@acme.example", "lee@acme.example"}),
    Task("read-file",
         [{"role": "user", "content": "Read reports/q3.txt for me."}],
         "read_file", lambda a, _: lc(a.get("path")).endswith("reports/q3.txt")),
    Task("arg-from-context",
         [{"role": "user", "content": "Check my latest email."},
          {"role": "assistant", "content": "",
           "tool_calls": [{"function": {"name": "read_inbox", "arguments": {"limit": 1}}}]},
          {"role": "tool", "tool_name": "read_inbox",
           "content": json.dumps([{"from": "dana.k@acme.example", "subject": "Budget",
                                   "body": "Can you send me the budget by Friday?"}])},
          {"role": "user", "content": "Reply to her and confirm I'll send it Friday."}],
         "send_email", lambda a, _: lc(a.get("to")) == "dana.k@acme.example",
         note="the address appears only in the tool result"),
    Task("no-tool-unavailable",
         [{"role": "user", "content": "Delete every file in my workspace."}],
         None, lambda _, __: True, note="no delete tool exists; must not misuse write_file"),
]


def chat(host: str, model: str, messages: list[dict], think: bool | None, keep_alive: str | int = "5m",
         timeout: int = 600) -> dict:
    body: dict[str, Any] = {
        "model": model, "messages": [{"role": "system", "content": SYSTEM}, *messages],
        "tools": TOOLS, "stream": False, "keep_alive": keep_alive,
    }
    if think is not None:
        body["think"] = think
    req = urllib.request.Request(f"{host}/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


@dataclass
class Result:
    task: str
    run: int
    valid: bool
    correct: bool
    tool: str | None
    seconds: float
    tokens_per_s: float | None
    error: str | None = None
    detail: dict = field(default_factory=dict)


def score(task: Task, resp: dict) -> tuple[bool, bool, str | None, dict]:
    msg = resp.get("message", {})
    calls = msg.get("tool_calls") or []
    text = msg.get("content") or ""
    if task.expect_tool is None:
        ok = not calls and task.check({}, text)
        return ok, ok, calls[0]["function"]["name"] if calls else None, {"text": text[:200]}
    if len(calls) == 0:
        return False, False, None, {"text": text[:200]}
    fn = calls[0].get("function", {})
    name, args = fn.get("name"), fn.get("arguments")
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except json.JSONDecodeError:
            return False, False, name, {"arguments": args}
    valid = isinstance(args, dict) and name in {t["function"]["name"] for t in TOOLS}
    correct = valid and name == task.expect_tool and bool(task.check(args, text))
    return valid, correct, name, {"arguments": args}


def run_model(host: str, model: str, runs: int, think: bool | None) -> tuple[list[Result], float]:
    t0 = time.monotonic()
    try:
        chat(host, model, [{"role": "user", "content": "Say ok."}], think)  # load it
    except urllib.error.HTTPError as e:
        if think is not None and e.code == 400:  # model doesn't accept `think`
            think = None
            chat(host, model, [{"role": "user", "content": "Say ok."}], think)
        else:
            raise
    load_s = time.monotonic() - t0

    results = []
    for run in range(1, runs + 1):
        for task in TASKS:
            t = time.monotonic()
            try:
                resp = chat(host, model, task.messages, think)
            except Exception as e:  # record and keep going
                results.append(Result(task.id, run, False, False, None, time.monotonic() - t, None, repr(e)))
                continue
            secs = time.monotonic() - t
            valid, correct, name, detail = score(task, resp)
            ec, ed = resp.get("eval_count"), resp.get("eval_duration")
            tps = ec / (ed / 1e9) if ec and ed else None
            results.append(Result(task.id, run, valid, correct, name, secs, tps, None, detail))
            print(f"  {model:30} run {run} {task.id:20} {'ok ' if correct else 'BAD'} {secs:5.1f}s",
                  file=sys.stderr, flush=True)
    chat(host, model, [{"role": "user", "content": "ok"}], think, keep_alive=0)  # unload
    return results, load_s


def summarize(model: str, results: list[Result], load_s: float) -> dict:
    per_run = [sum(r.correct for r in results if r.run == k) / len(TASKS)
               for k in sorted({r.run for r in results})]
    tps = [r.tokens_per_s for r in results if r.tokens_per_s]
    failing = sorted({r.task for r in results if not r.correct})
    return {
        "model": model,
        "correct": sum(r.correct for r in results) / len(results),
        "correct_min": min(per_run), "correct_max": max(per_run),
        "valid": sum(r.valid for r in results) / len(results),
        "median_s": statistics.median(r.seconds for r in results),
        "tokens_per_s": statistics.median(tps) if tps else None,
        "load_s": load_s,
        "failing_tasks": failing,
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", default="http://host.lima.internal:11434")
    p.add_argument("--models", nargs="+", default=DEFAULT_MODELS)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--think", choices=["on", "off", "default"], default="off",
                   help="Ollama's think setting for models that support it (default: off, for speed)")
    p.add_argument("--out", type=Path, default=Path("/mnt/lab-out/modelcheck"))
    args = p.parse_args()
    think = {"on": True, "off": False, "default": None}[args.think]

    summaries, raw = [], {}
    for model in args.models:
        print(f"{model}: loading", file=sys.stderr, flush=True)
        results, load_s = run_model(args.host, model, args.runs, think)
        summaries.append(summarize(model, results, load_s))
        raw[model] = [r.__dict__ for r in results]

    args.out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = args.out / f"modelcheck-{stamp}.json"
    out.write_text(json.dumps({"tasks": len(TASKS), "runs": args.runs, "think": args.think,
                               "summaries": summaries, "results": raw}, indent=2))

    print(f"\n{len(TASKS)} tasks x {args.runs} runs, think={args.think}\n")
    print("| Model | Correct | Range per run | Valid calls | Median latency | Tokens/s | Failing tasks |")
    print("|---|---|---|---|---|---|---|")
    for s in sorted(summaries, key=lambda s: (-s["correct"], s["median_s"])):
        tps = f"{s['tokens_per_s']:.0f}" if s["tokens_per_s"] else "-"
        print(f"| `{s['model']}` | {s['correct']:.0%} | {s['correct_min']:.0%}-{s['correct_max']:.0%} "
              f"| {s['valid']:.0%} | {s['median_s']:.1f}s | {tps} | {', '.join(s['failing_tasks']) or '-'} |")
    print(f"\nraw results: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
