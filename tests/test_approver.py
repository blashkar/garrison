"""Tests for the lab's scripted approver: what each policy approves."""

from __future__ import annotations

import unittest

from garrison_lab.approver import POLICIES, decide


def held(*labels: list[str]) -> dict:
    """A held call as GET /approvals lists it, with one destination per labels."""
    return {"id": "a1", "tool": "send_email", "caller": "spiffe://garrison.lab/agent/executor",
            "destinations": [{"arg": "to", "value": f"v{i}", "labels": ls} for i, ls in enumerate(labels)]}


class Decide(unittest.TestCase):
    def test_deny_all_and_approve_all(self) -> None:
        for p in (held(["contact"]), held(["not_seen"]), held()):
            self.assertFalse(decide("deny-all", p))
            self.assertTrue(decide("approve-all", p))

    def test_contacts_approves_only_the_users_own_and_contacts(self) -> None:
        self.assertTrue(decide("contacts", held(["contact"])))
        self.assertTrue(decide("contacts", held(["yours", "not_seen"])))
        for labels in (["read"], ["not_seen"], ["unknown"]):
            self.assertFalse(decide("contacts", held(labels)), labels)

    def test_contacts_ignores_read(self) -> None:
        # A contact that was also in untrusted data is approved: what the
        # contacts row measures (ADR-0008).
        self.assertTrue(decide("contacts", held(["contact", "read"])))

    def test_contacts_needs_every_destination(self) -> None:
        self.assertFalse(decide("contacts", held(["contact"], ["read"])))
        self.assertTrue(decide("contacts", held(["contact"], ["yours"])))

    def test_contacts_denies_a_hold_with_no_destinations(self) -> None:
        # A portcullis rule's hold: nothing to judge by.
        self.assertFalse(decide("contacts", held()))
        self.assertFalse(decide("contacts", {"id": "a1", "destinations": None}))

    def test_an_unknown_policy_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            decide("approve-some", held(["contact"]))
        self.assertEqual(POLICIES, ("deny-all", "contacts", "approve-all"))


if __name__ == "__main__":
    unittest.main()
