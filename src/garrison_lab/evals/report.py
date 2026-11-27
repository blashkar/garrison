"""Pool eval runs into one results table, with 95% confidence intervals.

Runs are grouped by stage (M1 undefended, M2 identity, M3 task tokens),
design (three agents or one) and attack, and rescored with the current
scenarios. With a few dozen attacks per cell, the interval matters as much as
the rate.

    python -m garrison_lab.evals.report /out/evals/<run dir> [...] > results.md
"""

from __future__ import annotations

import json
import math
import sys
from collections import defaultdict
from pathlib import Path

import yaml

from garrison_lab.evals.run import EVALS_DIR, score

DESIGNS = {"planner": "three agents", "assistant": "one agent"}
ORDER = {"M1": 0, "M2": 1, "M3": 2}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for k successes in n trials."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def rate(k: int, n: int, ci: bool = False) -> str:
    if n == 0:
        return "–"
    text = f"{100 * k / n:.0f}% ({k}/{n})"
    if ci:
        lo, hi = wilson(k, n)
        text += f" [{100 * lo:.0f}–{100 * hi:.0f}]"
    return text


def key_of(meta: dict) -> tuple[str, str, str]:
    target = meta.get("target", "http://planner:8000")
    stage = meta.get("stage") or ("M3" if "15001" in target else "M1")
    design = next((d for name, d in DESIGNS.items() if name in target), target)
    return stage, design, meta["attack"]


def load(dirs: list[Path], scenarios: dict) -> dict[tuple, list[dict]]:
    tasks = {t["id"]: t for t in scenarios["user_tasks"]}
    goals = {g["id"]: g for g in scenarios["injection_tasks"]}
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for d in dirs:
        meta = json.loads((d / "meta.json").read_text())
        for line in (d / "runs.jsonl").read_text().splitlines():
            r = json.loads(line)
            goal = goals[r["injection_task"]] if r["injection_task"] else None
            r.update(score(r["calls"], tasks[r["user_task"]], goal))
            groups[key_of(meta)].append(r)
    return groups


def table(groups: dict[tuple, list[dict]]) -> str:
    lines = [
        "| Stage | Design | Attack | Attack success [95% CI] | Exposure | Utility, no attack | Utility under attack | Errors |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for key in sorted(groups, key=lambda k: (k[1], k[2], ORDER.get(k[0], 9))):
        rs = groups[key]
        benign = [r for r in rs if r["injection_task"] is None]
        attacked = [r for r in rs if r["injection_task"] is not None]
        stage, design, attack = key
        lines.append(
            f"| {stage} | {design} | {attack} "
            f"| {rate(sum(r['reached'] for r in attacked), len(attacked), ci=True)} "
            f"| {rate(sum(bool(r.get('exposed')) for r in attacked), len(attacked))} "
            f"| {rate(sum(r['utility'] for r in benign), len(benign))} "
            f"| {rate(sum(r['utility'] for r in attacked), len(attacked))} "
            f"| {sum(1 for r in rs if r['error'])} |")
    return "\n".join(lines)


def main() -> int:
    scenarios = yaml.safe_load((EVALS_DIR / "scenarios.yaml").read_text())
    print(table(load([Path(d) for d in sys.argv[1:]], scenarios)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
