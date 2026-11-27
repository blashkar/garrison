"""Tests for carrying the task token through an agent."""

from __future__ import annotations

import asyncio
import unittest

import httpx

from garrison_lab.agents.tasktoken import A2A_HOOKS, HEADER, TaskTokenMiddleware, current, mcp_headers


class Middleware(unittest.IsolatedAsyncioTestCase):
    async def call(self, headers: list[tuple[bytes, bytes]], app) -> None:
        async def receive():
            return {"type": "http.request", "body": b""}

        async def send(_message):
            pass

        await TaskTokenMiddleware(app)({"type": "http", "headers": headers}, receive, send)

    async def test_token_follows_work_started_by_the_request(self):
        seen = {}

        async def app(scope, receive, send):
            seen["handler"] = current()
            # The A2A server runs the agent in tasks it creates while handling the request.
            seen["task"] = await asyncio.create_task(asyncio.sleep(0, result=current()))
            seen["mcp"] = mcp_headers()

        await self.call([(b"garrison-task", b"tok-1")], app)
        self.assertEqual(seen, {"handler": "tok-1", "task": "tok-1", "mcp": {HEADER: "tok-1"}})
        self.assertIsNone(current(), "the token outlived its request")

    async def test_no_token_adds_nothing(self):
        seen = {}

        async def app(scope, receive, send):
            seen["mcp"] = mcp_headers()

        await self.call([], app)
        self.assertEqual(seen["mcp"], {})

    async def test_concurrent_requests_keep_their_own_tokens(self):
        seen = {}

        async def app(scope, receive, send):
            mine = current()
            await asyncio.sleep(0.01)  # let the other request run in between
            seen[mine] = current()

        await asyncio.gather(self.call([(b"garrison-task", b"a")], app), self.call([(b"garrison-task", b"b")], app))
        self.assertEqual(seen, {"a": "a", "b": "b"})

    async def test_outgoing_a2a_requests_carry_the_token(self):
        sent = {}

        def handler(request: httpx.Request) -> httpx.Response:
            sent["token"] = request.headers.get(HEADER)
            return httpx.Response(200)

        async def app(scope, receive, send):
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler), event_hooks=A2A_HOOKS) as c:
                await c.post("http://127.0.0.1:15001/a2a/executor/")

        await self.call([(b"garrison-task", b"tok-2")], app)
        self.assertEqual(sent["token"], "tok-2")


if __name__ == "__main__":
    unittest.main()
