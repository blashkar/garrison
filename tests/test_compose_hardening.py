"""Every container the lab runs is hardened, and only a workload's own SPIRE
agent can read its join token.

The compose files are parsed as YAML (anchors and merge keys resolved), and
an overlay file is checked merged onto the base file it extends, as `docker
compose -f base -f overlay` runs it. Services are found, not listed, so a new
one is covered without updating this test.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SHORT_VOLUME = re.compile(r"^(\$\{[^}]*\}[^:]*|[^:]*):([^:]+)(?::(.+))?$")


def stacks() -> dict[str, list[dict]]:
    """Maps each base file, with the overlays it takes, to its layers.

    A file is an overlay if it changes a service it doesn't define fully (no
    image or build); it extends every base that defines those services.
    """
    files = {}
    for path in sorted(ROOT.glob("compose*.y*ml")):
        files[path.name] = (yaml.safe_load(path.read_text()) or {}).get("services") or {}
    partial = {
        name: {s for s, svc in services.items() if not {"image", "build"} & set(svc or {})}
        for name, services in files.items()
    }
    bases = [name for name in files if not partial[name]]
    out = {}
    for base in bases:
        names = [base] + [o for o in files if partial[o] and partial[o] <= set(files[base])]
        out[" + ".join(names)] = [files[n] for n in names]
    for name in files:
        if partial[name] and not any(partial[name] <= set(files[b]) for b in bases):
            raise AssertionError(f"{name} extends no base file")
    return out


def volume_source(v) -> tuple[str, bool]:
    """Returns a volume's source and whether it's mounted read-only."""
    if isinstance(v, dict):
        return str(v.get("source", "")), v.get("read_only") is True
    m = SHORT_VOLUME.match(str(v))
    if not m:
        return str(v), False  # unparsed: checked as a whole, never read-only
    return m.group(1), "ro" in (m.group(3) or "").split(",")


def hardening_problems(layers: list[dict]) -> list[str]:
    """What's missing from one service, given its layers in order."""
    problems = []
    read_only = [layer["read_only"] for layer in layers if "read_only" in layer]
    if not read_only or any(r is not True for r in read_only):
        problems.append("read_only isn't true in every layer that sets it")
    if "ALL" not in {c for layer in layers for c in layer.get("cap_drop") or []}:
        problems.append("cap_drop doesn't include ALL")
    if any(layer.get("cap_add") for layer in layers):
        problems.append("cap_add is set")
    if any(layer.get("privileged") for layer in layers):
        problems.append("privileged is set")
    opts = {o for layer in layers for o in layer.get("security_opt") or []}
    if not opts & {"no-new-privileges", "no-new-privileges:true"} or "no-new-privileges:false" in opts:
        problems.append("no-new-privileges isn't set")
    return problems


def state_problems(name: str, layers: list[dict]) -> list[str]:
    """Only spire-agent-<w> may mount from GARRISON_STATE, and only
    ${GARRISON_STATE}/<w>, read-only."""
    mounts = [volume_source(v) for layer in layers for v in layer.get("volumes") or []]
    state = [(source, ro) for source, ro in mounts if "GARRISON_STATE" in source]
    m = re.fullmatch(r"spire-agent-([a-z0-9-]+)", name)
    if not m:
        return [f"mounts from GARRISON_STATE: {s}" for s, _ in state]
    own = "${GARRISON_STATE}/" + m.group(1)
    if [s for s, _ in state] != [own]:
        return [f"must mount {own} and nothing else from GARRISON_STATE, mounts {[s for s, _ in state]}"]
    if not state[0][1]:
        return [f"{own} isn't mounted read-only"]
    return []


class ComposeFilesTest(unittest.TestCase):
    def services(self):
        """Every (stack, service name, its layers), failing if there are none."""
        out = []
        for stack, layers in stacks().items():
            for name in sorted({s for layer in layers for s in layer}):
                out.append((stack, name, [layer[name] or {} for layer in layers if name in layer]))
        self.assertTrue(out, "no compose services found")
        return out

    def test_every_service_is_hardened(self):
        for stack, name, layers in self.services():
            with self.subTest(stack=stack, service=name):
                self.assertEqual(hardening_problems(layers), [])

    def test_only_a_workloads_spire_agent_mounts_its_state(self):
        services = self.services()
        self.assertTrue(any(n.startswith("spire-agent-") for _, n, _ in services), "no SPIRE agents found")
        for stack, name, layers in services:
            with self.subTest(stack=stack, service=name):
                self.assertEqual(state_problems(name, layers), [])


HARDENED = {"read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"]}


class ChecksTest(unittest.TestCase):
    """The checks themselves, on made-up services."""

    def test_a_hardened_service_passes(self):
        self.assertEqual(hardening_problems([HARDENED]), [])

    def test_each_weakening_is_caught(self):
        for change in [
            {"read_only": False}, {"cap_drop": ["NET_RAW"]}, {"cap_add": ["NET_ADMIN"]},
            {"privileged": True}, {"security_opt": []},
        ]:
            with self.subTest(change=change):
                self.assertNotEqual(hardening_problems([{**HARDENED, **change}]), [])

    def test_an_overlay_cant_weaken_its_base(self):
        for overlay in [{"read_only": False}, {"cap_add": ["SYS_ADMIN"]}, {"privileged": True},
                        {"security_opt": ["no-new-privileges:false"]}]:
            with self.subTest(overlay=overlay):
                self.assertNotEqual(hardening_problems([HARDENED, overlay]), [])

    def test_every_form_of_the_state_folder_is_caught(self):
        for source in ["${GARRISON_STATE}", "$GARRISON_STATE", "${GARRISON_STATE}/planner",
                       "$GARRISON_STATE/planner", "${GARRISON_STATE:-/a}/planner", "/x/${GARRISON_STATE}",
                       "/x/${GARRISON_STATE:-/a:b}"]:
            for v in [f"{source}:/x:ro", {"type": "bind", "source": source, "target": "/x", "read_only": True}]:
                with self.subTest(volume=v):
                    self.assertNotEqual(state_problems("simworld", [{"volumes": [v]}]), [])
                    if source != "${GARRISON_STATE}/planner":
                        self.assertNotEqual(state_problems("spire-agent-planner", [{"volumes": [v]}]), [])

    def test_a_spire_agent_may_mount_only_its_own_folder_read_only(self):
        own = "${GARRISON_STATE}/planner"
        self.assertEqual(state_problems("spire-agent-planner", [{"volumes": [f"{own}:/bootstrap:ro"]}]), [])
        long = {"type": "bind", "source": own, "target": "/bootstrap", "read_only": True}
        self.assertEqual(state_problems("spire-agent-planner", [{"volumes": [long]}]), [])
        for volumes in [[f"{own}:/bootstrap"], [f"{own}:/bootstrap:rw"],
                        [f"{own}:/bootstrap:ro", "${GARRISON_STATE}/gateway:/g:ro"], []]:
            with self.subTest(volumes=volumes):
                self.assertNotEqual(state_problems("spire-agent-planner", [{"volumes": volumes}]), [])


if __name__ == "__main__":
    unittest.main()
