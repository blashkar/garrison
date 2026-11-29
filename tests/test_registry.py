"""The gateway's tool catalog must match the tool server it guards.

The sink rule checks the destination arguments the catalog names, and the
gateway refuses arguments the catalog doesn't list. If the server gained an
argument (a cc on send_email) the catalog didn't, calls using it would be
refused; if the catalog listed one the server doesn't take, the rule would be
checking nothing. Either way, this test fails first.
"""

from __future__ import annotations

import asyncio
import unittest
from pathlib import Path

import yaml

from garrison_lab.simworld import server

REGISTRY = Path(__file__).resolve().parent.parent / "deploy" / "garrison" / "registry.yaml"


def server_args() -> dict[str, set[str]]:
    tools = asyncio.run(server.mcp.list_tools())
    out = {}
    for t in tools:
        schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", None) or {}
        out[t.name] = set(schema.get("properties", {}))
    return out


class CatalogMatchesServer(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = yaml.safe_load(REGISTRY.read_text())["tools"]
        self.server = server_args()

    def test_same_tools(self) -> None:
        self.assertEqual(set(self.catalog), set(self.server))

    def test_same_arguments(self) -> None:
        for name, tool in self.catalog.items():
            with self.subTest(tool=name):
                self.assertEqual(set(tool["args"]), self.server[name])

    def test_destinations_are_arguments(self) -> None:
        for name, tool in self.catalog.items():
            with self.subTest(tool=name):
                self.assertLessEqual(set(tool.get("destinations", [])), set(tool["args"]))


if __name__ == "__main__":
    unittest.main()
