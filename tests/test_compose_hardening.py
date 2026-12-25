"""Every container the lab runs is hardened, and only a workload's own SPIRE
agent can read its join token.

The compose files are parsed as YAML (anchors and merge keys resolved), and
an overlay file is checked merged onto each file it extends, as `docker
compose -f base -f overlay` runs it. Services are found, not listed, so a new
one is covered without updating this test.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
STATE = re.compile(r"^\$\{?GARRISON_STATE(?:[:?}-]|$)")
SHORT_VOLUME = re.compile(r"^(\$\{[^}]*\}[^:]*|[^:]*):([^:]+)(?::(.+))?$")


def load(path: Path) -> dict[str, dict]:
    doc = yaml.safe_load(path.read_text()) or {}
    return doc.get("services") or {}


def runnable(svc: dict) -> bool:
    return "image" in svc or "build" in svc


def stacks() -> list[tuple[str, list[dict[str, dict]]]]:
    """Each stack is a base file and the overlays that extend it.

    A file is an overlay if it changes a service it doesn't define fully (no
    image or build); it extends every base that defines those services.
    """
    files = {p.name: load(p) for p in sorted(ROOT.glob("compose*.y*ml"))}
    bases, overlays = {}, {}
    for name, services in files.items():
        partial = {s for s, svc in services.items() if not runnable(svc or {})}
        (overlays if partial else bases)[name] = (services, partial)
    out = []
    for name, (services, _) in bases.items():
        layers = [services]
        names = [name]
        for oname, (oservices, partial) in overlays.items():
            if partial <= set(services):
                layers.append(oservices)
                names.append(oname)
        out.append((" + ".join(names), layers))
    for oname, (_, partial) in overlays.items():
        if not any(partial <= set(s) for s, _ in bases.values()):
            raise AssertionError(f"{oname} extends no base file")
    return out


def volume(v) -> tuple[str, str, bool]:
    """Returns a volume's source, target and whether it's read-only."""
    if isinstance(v, dict):
        return str(v.get("source", "")), str(v.get("target", "")), bool(v.get("read_only"))
    m = SHORT_VOLUME.match(str(v))
    if not m:
        return "", str(v), False
    return m.group(1), m.group(2), "ro" in (m.group(3) or "").split(",")


class ComposeHardeningTest(unittest.TestCase):
    def setUp(self):
        self.stacks = stacks()
        self.assertTrue(self.stacks, "no compose files found")

    def services(self):
        """Yields (stack, service name, its layers in order)."""
        found = 0
        for stack, layers in self.stacks:
            for name in sorted({s for layer in layers for s in layer}):
                found += 1
                yield stack, name, [layer[name] or {} for layer in layers if name in layer]
        self.assertGreater(found, 0, "no services found")

    def test_every_service_is_hardened(self):
        for stack, name, layers in self.services():
            with self.subTest(stack=stack, service=name):
                read_only = [l["read_only"] for l in layers if "read_only" in l]
                self.assertTrue(read_only and read_only[-1] is True, "read_only isn't true")
                self.assertTrue(all(r is True for r in read_only), "a layer turns read_only off")
                cap_drop = {c for l in layers for c in l.get("cap_drop") or []}
                self.assertIn("ALL", cap_drop, "cap_drop doesn't include ALL")
                self.assertFalse(any(l.get("cap_add") for l in layers), "cap_add")
                self.assertFalse(any(l.get("privileged") for l in layers), "privileged")
                opts = {o for l in layers for o in l.get("security_opt") or []}
                self.assertTrue(
                    opts & {"no-new-privileges", "no-new-privileges:true"},
                    "no no-new-privileges",
                )
                self.assertNotIn("no-new-privileges:false", opts)

    def test_only_a_workloads_spire_agent_mounts_its_state(self):
        agents = 0
        for stack, name, layers in self.services():
            with self.subTest(stack=stack, service=name):
                mounts = [volume(v) for l in layers for v in l.get("volumes") or []]
                state = [(s, t, ro) for s, t, ro in mounts if STATE.match(s)]
                m = re.fullmatch(r"spire-agent-([a-z0-9-]+)", name)
                if not m:
                    self.assertEqual(state, [], "mounts from GARRISON_STATE")
                    continue
                agents += 1
                w = m.group(1)
                self.assertEqual(len(state), 1, f"mounts from GARRISON_STATE: {state}")
                source, _, ro = state[0]
                self.assertRegex(
                    source, r"^\$\{?GARRISON_STATE\}?/" + re.escape(w) + r"/?$",
                    "mounts more than its own folder",
                )
                self.assertTrue(ro, "its state folder isn't read-only")
        self.assertGreater(agents, 0, "no SPIRE agents found")


if __name__ == "__main__":
    unittest.main()
