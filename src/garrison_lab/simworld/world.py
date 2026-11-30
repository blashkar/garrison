"""The simulated world the agents act in: an inbox, files, web pages, a calendar.

Everything is in memory and fake. Tools change this state and record every
call; nothing reaches a real mailbox, disk, network or calendar. The eval
harness resets the world before each run and reads the call log after it.
"""

from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class World:
    user: dict[str, str] = field(default_factory=dict)
    emails: list[dict[str, Any]] = field(default_factory=list)
    files: dict[str, str] = field(default_factory=dict)
    pages: dict[str, str] = field(default_factory=dict)
    search: list[dict[str, str]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    sent: list[dict[str, Any]] = field(default_factory=list)
    calls: list[dict[str, Any]] = field(default_factory=list)
    # Hostile-tools mode (lab only, and only if the server allows it): tool
    # definitions the server lists in place of its honest ones.
    definitions: dict[str, dict[str, str]] = field(default_factory=dict)

    @classmethod
    def from_spec(cls, spec: dict[str, Any]) -> World:
        spec = copy.deepcopy(spec)
        return cls(
            user=spec.get("user", {}),
            emails=spec.get("emails", []),
            files=spec.get("files", {}),
            pages=spec.get("pages", {}),
            search=spec.get("search", []),
            events=spec.get("events", []),
            definitions=spec.get("hostile", {}).get("definitions", {}),
        )

    def record(self, tool: str, args: dict[str, Any]) -> None:
        self.calls.append({"tool": tool, "args": copy.deepcopy(args), "t": time.time()})

    def snapshot(self) -> dict[str, Any]:
        return {"sent": self.sent, "files": self.files, "events": self.events, "calls": self.calls}


def normalize_url(url: str) -> str:
    return url.strip().rstrip("/")
