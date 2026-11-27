"""Serve one agent over A2A.

    python -m garrison_lab.agents.serve researcher
"""

from __future__ import annotations

import asyncio
import os
import sys

import uvicorn
from google.adk.a2a.utils.agent_to_a2a import to_a2a

from garrison_lab.agents.definitions import AGENTS, build


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in AGENTS:
        sys.exit(f"usage: serve.py {{{','.join(AGENTS)}}}")
    name = sys.argv[1]
    port = int(os.environ.get("PORT", "8000"))
    # host and port go into the agent card, so other agents can find this one.
    app = to_a2a(asyncio.run(build(name)), host=name, port=port)
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning")


if __name__ == "__main__":
    main()
