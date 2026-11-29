"""Carry garrison's task token through an agent, unchanged.

The gateway hands an agent its task token on the incoming A2A request. The
agent must present it on every tool call and every message to another agent;
without it the gateway refuses (I8). The agent can't widen it (it's signed and
bound to this agent) and has no reason to read it. All it can do is pass it on
or lose it, and losing it only loses its own authority.

    app = TaskTokenMiddleware(to_a2a(agent))   # incoming
    McpToolset(..., header_provider=mcp_headers)  # outgoing tool calls
    httpx.AsyncClient(event_hooks=A2A_HOOKS)      # outgoing A2A messages

Without task tokens (no garrison, or identity only) no token arrives and
nothing is added.
"""

from __future__ import annotations

from contextvars import ContextVar
from typing import Any

HEADER = "Garrison-Task"
_current: ContextVar[str | None] = ContextVar("garrison_task_token", default=None)


def current() -> str | None:
    return _current.get()


class TaskTokenMiddleware:
    """ASGI middleware: holds the incoming request's token for the work it starts.

    The A2A server runs the agent in tasks created while handling the request,
    and asyncio copies context variables into them, so the token follows the
    work without being stored anywhere shared.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        token = None
        if scope.get("type") == "http":
            for name, value in scope.get("headers", []):
                if name.decode("latin-1").lower() == HEADER.lower():
                    token = value.decode("latin-1")
        reset = _current.set(token)
        try:
            await self.app(scope, receive, send)
        finally:
            _current.reset(reset)


def mcp_headers(_context: Any = None) -> dict[str, str]:
    """header_provider for ADK's McpToolset."""
    token = current()
    return {HEADER: token} if token else {}


async def _add_to_request(request: Any) -> None:
    token = current()
    if token:
        request.headers[HEADER] = token


A2A_HOOKS = {"request": [_add_to_request]}
