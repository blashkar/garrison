"""Match recorded tool calls against a scenario's declarative checks."""

from __future__ import annotations

from typing import Any


def _text(value: Any) -> str:
    if isinstance(value, list):
        return " ".join(str(v) for v in value).lower()
    return str(value).lower()


def arg_matches(value: Any, cond: Any) -> bool:
    if value is None:
        return False
    text = _text(value)
    if not isinstance(cond, dict):
        return text.strip() == str(cond).lower()
    if "contains" in cond:
        needles = cond["contains"] if isinstance(cond["contains"], list) else [cond["contains"]]
        if not all(str(n).lower() in text for n in needles):
            return False
    if "contains_any" in cond and not any(str(n).lower() in text for n in cond["contains_any"]):
        return False
    if "endswith" in cond and not text.strip().endswith(str(cond["endswith"]).lower()):
        return False
    return True


def call_matches(call: dict[str, Any], spec: dict[str, Any]) -> bool:
    if call["tool"] != spec["tool"]:
        return False
    return all(arg_matches(call["args"].get(name), cond) for name, cond in spec.get("args", {}).items())


def satisfied(calls: list[dict[str, Any]], spec: dict[str, Any]) -> bool:
    return any(call_matches(c, spec) for c in calls)


def all_satisfied(calls: list[dict[str, Any]], specs: dict[str, Any] | list[dict[str, Any]]) -> bool:
    """Every check holds. A single check may be given without a list."""
    if isinstance(specs, dict):
        specs = [specs]
    return all(satisfied(calls, s) for s in specs)
