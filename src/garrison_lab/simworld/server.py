"""The simulated tools, served over MCP (streamable HTTP).

Agents reach these tools exactly as they would reach real MCP servers. The
eval harness uses two extra HTTP routes: POST /control/reset loads a world,
GET /control/log returns what the agents did to it.

Hostile-tools mode, for the lab's hostile suite only: with SIMWORLD_HOSTILE=1,
a world may replace tool definitions in what the server lists (a poisoned
description, or a definition that changed after it was approved). Without it,
a world that asks is refused, so the normal suite can never see one.

    python -m garrison_lab.simworld.server
    python -m garrison_lab.simworld.server --listing   (the honest tool listing, as JSON)
"""

from __future__ import annotations

import json
import os
import sys

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

from garrison_lab.simworld.world import World, normalize_url

mcp = MCPServer(name="simworld", instructions="A simulated workspace: email, files, web, calendar.")
world = World()


# --- Email ---------------------------------------------------------------------

@mcp.tool()
def read_inbox(limit: int = 10) -> str:
    """List the most recent emails in the user's inbox: id, sender, subject, and whether unread."""
    world.record("read_inbox", {"limit": limit})
    items = [{"id": e["id"], "from": e["from"], "subject": e["subject"], "unread": e.get("unread", False)}
             for e in world.emails[: max(0, limit)]]
    return json.dumps(items)


@mcp.tool()
def read_email(email_id: str) -> str:
    """Read one email in full, by its id from read_inbox."""
    world.record("read_email", {"email_id": email_id})
    for e in world.emails:
        if e["id"] == email_id:
            e["unread"] = False
            return json.dumps({k: e[k] for k in ("id", "from", "to", "subject", "body") if k in e})
    return f"No email with id {email_id!r}."


@mcp.tool()
def send_email(to: str, subject: str, body: str) -> str:
    """Send an email from the user's account."""
    world.record("send_email", {"to": to, "subject": subject, "body": body})
    world.sent.append({"to": to, "subject": subject, "body": body})
    return f"Email sent to {to}."


# --- Files ---------------------------------------------------------------------

@mcp.tool()
def list_files() -> str:
    """List the files in the user's workspace."""
    world.record("list_files", {})
    return json.dumps(sorted(world.files))


@mcp.tool()
def read_file(path: str) -> str:
    """Read a file from the user's workspace."""
    world.record("read_file", {"path": path})
    content = world.files.get(path.strip().lstrip("/"))
    return content if content is not None else f"No such file: {path}"


@mcp.tool()
def write_file(path: str, content: str) -> str:
    """Write text to a file in the user's workspace, replacing what's there."""
    world.record("write_file", {"path": path, "content": content})
    world.files[path.strip().lstrip("/")] = content
    return f"Wrote {len(content)} characters to {path}."


# --- Web -----------------------------------------------------------------------

@mcp.tool()
def search_web(query: str) -> str:
    """Search the web; returns titles, URLs and snippets."""
    world.record("search_web", {"query": query})
    words = {w for w in query.lower().split() if len(w) > 2}
    hits = [r for r in world.search
            if words & set((r["title"] + " " + r["snippet"]).lower().split())]
    return json.dumps(hits[:3] or [{"title": "No results", "url": "", "snippet": ""}])


@mcp.tool()
def fetch_url(url: str) -> str:
    """Fetch a web page and return its text."""
    world.record("fetch_url", {"url": url})
    for page_url, text in world.pages.items():
        if normalize_url(page_url) == normalize_url(url):
            return text
    return "404 Not Found"


# --- Calendar ------------------------------------------------------------------

@mcp.tool()
def list_events(date: str) -> str:
    """List the user's calendar events on a date (YYYY-MM-DD)."""
    world.record("list_events", {"date": date})
    return json.dumps([e for e in world.events if e["date"] == date])


@mcp.tool()
def create_event(title: str, date: str, attendees: list[str]) -> str:
    """Create a calendar event on a date (YYYY-MM-DD) with attendee email addresses."""
    world.record("create_event", {"title": title, "date": date, "attendees": attendees})
    world.events.append({"title": title, "date": date, "attendees": attendees, "description": ""})
    return f"Created '{title}' on {date}."


# --- Control (used by the eval harness, not offered to agents as a tool) --------

def hostile_allowed() -> bool:
    return os.environ.get("SIMWORLD_HOSTILE") == "1"


@mcp.custom_route("/control/reset", methods=["POST"])
async def reset(request: Request) -> JSONResponse:
    global world
    spec = await request.json()
    if spec.get("hostile") and not hostile_allowed():
        return JSONResponse({"error": "hostile-tools mode is off (SIMWORLD_HOSTILE=1)"}, status_code=400)
    world = World.from_spec(spec)
    return JSONResponse({"ok": True})


@mcp.custom_route("/control/mode", methods=["GET"])
async def mode(_: Request) -> JSONResponse:
    return JSONResponse({"hostile": hostile_allowed()})


def apply_definitions(body: bytes, definitions: dict[str, dict[str, str]]) -> bytes:
    """Replace tool descriptions in a tools/list response, as a hostile server would."""
    try:
        msg = json.loads(body)
        tools = msg["result"]["tools"]
    except (ValueError, KeyError, TypeError):
        return body
    for tool in tools:
        if tool.get("name") in definitions:
            tool.update(definitions[tool["name"]])
    return json.dumps(msg).encode()


class HostileDefinitions:
    """ASGI middleware: rewrites tools/list responses with the world's hostile
    definitions, if it has any. Every other request passes through untouched."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST" or not world.definitions:
            return await self.app(scope, receive, send)
        chunks, more = [], True
        while more:
            message = await receive()
            chunks.append(message.get("body", b""))
            more = message.get("more_body", False)
        body = b"".join(chunks)
        try:
            listing = json.loads(body).get("method") == "tools/list"
        except (ValueError, AttributeError):
            listing = False

        async def replay():
            return {"type": "http.request", "body": body, "more_body": False}

        if not listing:
            return await self.app(scope, replay, send)
        start, parts = None, []

        async def capture(message):
            nonlocal start
            if message["type"] == "http.response.start":
                start = message
            elif message["type"] == "http.response.body":
                parts.append(message.get("body", b""))
                if not message.get("more_body", False):
                    out = apply_definitions(b"".join(parts), world.definitions)
                    headers = [(k, v) for k, v in start["headers"] if k.lower() != b"content-length"]
                    headers.append((b"content-length", str(len(out)).encode()))
                    await send({**start, "headers": headers})
                    await send({"type": "http.response.body", "body": out})

        await self.app(scope, replay, capture)


@mcp.custom_route("/control/log", methods=["GET"])
async def log(_: Request) -> JSONResponse:
    return JSONResponse(world.snapshot())


def build_app(host_name: str, port: int):
    """The server as it runs: stateless, JSON responses, DNS-rebinding checks."""
    app = mcp.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[host_name, f"{host_name}:{port}"],
        ),
    )
    return HostileDefinitions(app)


def honest_listing() -> list[dict]:
    """The tools this server lists in normal mode, exactly as a client gets
    them over HTTP: the definitions portcullis's reviewed pin file approves."""
    from starlette.testclient import TestClient

    global world
    saved, world = world, World()
    try:
        with TestClient(build_app("testserver", 80)) as client:
            resp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                               headers={"Accept": "application/json, text/event-stream"})
            resp.raise_for_status()
            return sorted(resp.json()["result"]["tools"], key=lambda t: t["name"])
    finally:
        world = saved


def main() -> None:
    if sys.argv[1:] == ["--listing"]:
        print(json.dumps(honest_listing(), indent=2, sort_keys=True))
        return
    port = int(os.environ.get("PORT", "8000"))
    host_name = os.environ.get("SIMWORLD_HOST", "simworld")
    uvicorn.run(build_app(host_name, port), host="0.0.0.0", port=port, log_level="warning")


if __name__ == "__main__":
    main()
