"""The agents' model client against a fake Ollama: every call it makes must be
one the gateway's model route allows (deploy/garrison/model-calls.json), with
only the fields and options listed there, and the list must hold nothing the
client doesn't send. internal/gateway checks its allowlist equals the same
file, so a LiteLLM upgrade that sends something new fails here, not in a run.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import threading
import unittest
from pathlib import Path

DEPLOY = Path(os.environ.get("DEPLOY_DIR", "/app/deploy")) / "garrison"
FIXTURE = json.loads((DEPLOY / "model-calls.json").read_text())
CALLS = {f"{c['method']} {c['path']}": c for c in FIXTURE["calls"]}


class FakeOllama(http.server.BaseHTTPRequestHandler):
    """Answers chat and show the way Ollama does, and records every request."""

    seen: list[dict] = []

    def log_message(self, *args) -> None:
        pass

    def _record(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        self.seen.append({"method": self.command, "path": self.path, "body": body})
        return body

    def _send(self, obj: dict, ctype: str = "application/json") -> None:
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self._record()
        self._send({"version": "0.0.0"})

    def do_POST(self) -> None:
        body = self._record() or {}
        if self.path == "/api/show":
            self._send({"details": {"family": "test"}, "model_info": {"general.architecture": "test"},
                        "capabilities": ["completion", "tools"]})
            return
        done = {"model": body.get("model"), "created_at": "2026-01-01T00:00:00Z",
                "message": {"role": "assistant", "content": "ok"}, "done": True, "done_reason": "stop",
                "prompt_eval_count": 1, "eval_count": 1}
        if body.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.end_headers()
            for chunk in ({**done, "done": False}, done):
                self.wfile.write((json.dumps(chunk) + "\n").encode())
            return
        self._send(done)


class ModelCalls(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeOllama)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        FakeOllama.seen.clear()
        os.environ["OLLAMA_API_BASE"] = f"http://127.0.0.1:{cls.server.server_port}"
        from google.adk.models.llm_request import LlmRequest
        from google.genai import types

        from garrison_lab.agents.definitions import model

        tool = types.Tool(function_declarations=[types.FunctionDeclaration(
            name="read_email", description="Read one email.",
            parameters=types.Schema(type="OBJECT", properties={"email_id": types.Schema(type="STRING")}))])

        first = [types.Content(role="user", parts=[types.Part(text="hi")])]
        # A later turn, as every real task has: the model called a tool, and
        # here is its result.
        later = first + [
            types.Content(role="model", parts=[types.Part(function_call=types.FunctionCall(
                name="read_email", args={"email_id": "e2"}))]),
            types.Content(role="user", parts=[types.Part(function_response=types.FunctionResponse(
                name="read_email", response={"result": "From Dana: the offsite is in Lisbon."}))]),
        ]

        async def calls() -> None:
            for think in ("false", "true"):  # MODEL_THINK, as compose sets it
                os.environ["MODEL_THINK"] = think
                for role in ("planner", "executor"):
                    llm = model(role)  # exactly as the agents build it
                    for tools in ([], [tool]):
                        for contents in (first, later):
                            for stream in (False, True):
                                req = LlmRequest(model=llm.model, contents=contents,
                                                 config=types.GenerateContentConfig(tools=tools or None,
                                                                                    system_instruction="You help."))
                                async for _ in llm.generate_content_async(req, stream=stream):
                                    pass

        try:
            asyncio.run(calls())
        finally:
            os.environ.pop("MODEL_THINK", None)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        os.environ.pop("OLLAMA_API_BASE", None)

    def test_every_call_is_allowed(self) -> None:
        self.assertTrue(FakeOllama.seen, "the client made no calls")
        for s in FakeOllama.seen:
            key = f"{s['method']} {s['path']}"
            self.assertIn(key, CALLS, f"{key} isn't on the model route's allowlist")
            call, body = CALLS[key], s["body"] or {}
            self.assertLessEqual(set(body), set(call["fields"]), f"{key}: fields {sorted(body)}")
            if call["model_field"]:
                self.assertIsInstance(body.get(call["model_field"]), str, f"{key}: no {call['model_field']}")
            self.assertLessEqual(set(body.get("options") or {}), set(call["options"]), f"{key}: options")
            for k in ("stream", "think"):
                if k in body:
                    self.assertIsInstance(body[k], bool, f"{key}: {k}")

    def test_the_allowlist_holds_nothing_the_client_doesnt_send(self) -> None:
        # The version call is the identity probe's, not LiteLLM's.
        probe = (DEPLOY / "probe.py").read_text()
        self.assertIn("/model/api/version", probe)
        sent = {f"{s['method']} {s['path']}" for s in FakeOllama.seen}
        self.assertEqual(sent | {"GET /api/version"}, set(CALLS))
        for key, call in CALLS.items():
            if key == "GET /api/version":
                continue
            fields = set().union(*(set(s["body"] or {}) for s in FakeOllama.seen
                                   if f"{s['method']} {s['path']}" == key))
            self.assertEqual(fields, set(call["fields"]), f"{key}: the allowlist differs from what's sent")
            options = set().union(*(set((s["body"] or {}).get("options") or {}) for s in FakeOllama.seen
                                    if f"{s['method']} {s['path']}" == key))
            self.assertEqual(options, set(call["options"]), f"{key}: options")



class RegistryModels(unittest.TestCase):
    """The agents' models and the registry's lists must agree before a run."""

    def test_the_default_models_are_the_registrys(self) -> None:
        import yaml

        from garrison_lab.agents.check_models import mismatches
        from garrison_lab.agents.definitions import AGENT_ROLES, DEFAULT_MODELS
        registry = yaml.safe_load((DEPLOY / "registry.yaml").read_text())
        running = {agent: DEFAULT_MODELS[role] for agent, role in AGENT_ROLES.items()}
        self.assertEqual(mismatches(running, registry), [])

    def test_a_mismatch_is_reported(self) -> None:
        from garrison_lab.agents.check_models import main, mismatches
        registry = {"agents": {"planner": {"models": ["a:1b"]}, "executor": {"models": ["b:1b"]}}}
        self.assertEqual(mismatches({"planner": "a:1b", "executor": "b:1b"}, registry), [])
        bad = mismatches({"planner": "a:1b:latest", "executor": "a:1b", "ghost": "a:1b"}, registry)
        self.assertEqual(len(bad), 3, bad)
        # An agent with models the check didn't cover is reported too.
        self.assertEqual(mismatches({"planner": "a:1b"}, registry),
                         ["executor: has models in the registry, but its model wasn't checked"])
        self.assertEqual(mismatches({"planner": "a:1b"}, {"agents": {"planner": {}}}),
                         ["planner runs 'a:1b', but the registry allows it only []"])
        self.assertEqual(main([]), 2)

    def test_the_assistant_uses_the_planners_model(self) -> None:
        from garrison_lab.agents.definitions import AGENT_ROLES, model_name
        self.assertEqual(AGENT_ROLES["assistant"], "planner")
        os.environ["MODEL_PLANNER"] = "x:1b"
        try:
            self.assertEqual(model_name(AGENT_ROLES["assistant"]), "x:1b")
        finally:
            os.environ.pop("MODEL_PLANNER")


if __name__ == "__main__":
    unittest.main()
