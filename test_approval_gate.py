import unittest

from prompt_safety_guard import Layer12HumanApprovalGate


class TestLayer12HumanApprovalGate(unittest.TestCase):
    def test_operation_not_in_policy_does_not_require_approval(self):
        gate = Layer12HumanApprovalGate(sensitive_operations={"delete_database"})
        self.assertFalse(gate.requires_approval("read_file"))

    def test_operation_in_policy_requires_approval(self):
        gate = Layer12HumanApprovalGate(sensitive_operations={"delete_database"})
        self.assertTrue(gate.requires_approval("delete_database"))

    def test_pattern_match_requires_approval(self):
        gate = Layer12HumanApprovalGate(sensitive_patterns=[r"^wire_transfer:"])
        self.assertTrue(gate.requires_approval("wire_transfer:acct-123"))
        self.assertFalse(gate.requires_approval("read_balance:acct-123"))

    def test_pending_approval_is_not_approved_until_decided(self):
        gate = Layer12HumanApprovalGate()
        approval_id = gate.request_approval("delete_database", {"table": "users"})
        self.assertFalse(gate.is_approved(approval_id))
        self.assertEqual(gate.status(approval_id), "pending")

    def test_approve_flips_status(self):
        gate = Layer12HumanApprovalGate()
        approval_id = gate.request_approval("delete_database")
        self.assertTrue(gate.approve(approval_id))
        self.assertTrue(gate.is_approved(approval_id))
        self.assertEqual(gate.status(approval_id), "approved")

    def test_deny_flips_status_and_stays_unapproved(self):
        gate = Layer12HumanApprovalGate()
        approval_id = gate.request_approval("delete_database")
        self.assertTrue(gate.deny(approval_id))
        self.assertFalse(gate.is_approved(approval_id))
        self.assertEqual(gate.status(approval_id), "denied")

    def test_cannot_decide_twice(self):
        gate = Layer12HumanApprovalGate()
        approval_id = gate.request_approval("delete_database")
        self.assertTrue(gate.approve(approval_id))
        self.assertFalse(gate.deny(approval_id))
        self.assertTrue(gate.is_approved(approval_id))

    def test_unknown_approval_id_is_not_approved(self):
        gate = Layer12HumanApprovalGate()
        self.assertFalse(gate.is_approved("does-not-exist"))
        self.assertIsNone(gate.status("does-not-exist"))


if __name__ == "__main__":
    unittest.main()
