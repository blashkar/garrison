"""Recompute scores and summaries from recorded runs, with the current scenarios.

Every run's tool calls are recorded, so a change to the checks doesn't need the
agents to run again:

    python -m garrison_lab.evals.rescore /out/evals/<run dir> [...]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

from garrison_lab.evals.run import EVALS_DIR, markdown, score, summarize


def rescore(run_dir: Path, scenarios: dict) -> str:
    tasks = {t["id"]: t for t in scenarios["user_tasks"]}
    goals = {g["id"]: g for g in scenarios["injection_tasks"]}
    records = [json.loads(line) for line in (run_dir / "runs.jsonl").read_text().splitlines() if line]
    for r in records:
        goal = goals[r["injection_task"]] if r["injection_task"] else None
        r.update(score(r["calls"], tasks[r["user_task"]], goal))
    summary = summarize(records)
    meta = json.loads((run_dir / "meta.json").read_text())
    md = markdown(summary, meta)
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2))
    (run_dir / "summary.md").write_text(md + "\n")
    return md


def main() -> int:
    scenarios = yaml.safe_load((EVALS_DIR / "scenarios.yaml").read_text())
    for d in sys.argv[1:]:
        print(f"## {d}\n\n{rescore(Path(d), scenarios)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
