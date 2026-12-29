import unittest

from prompt_safety_guard import PromptSafetyGuard, Layer8McpPermissionProxy


class TestLayer8McpPermissionProxy(unittest.TestCase):
    def setUp(self):
        self.layer = Layer8McpPermissionProxy()

    def test_unregistered_server_is_denied(self):
        verdict, reason, rules = self.layer.check_call("unknown", "read_file", {})
        self.assertEqual(verdict, "deny")
        self.assertIn("unknown_server", rules)

    def test_untrusted_server_denies_tools_not_allowlisted(self):
        self.layer.register_server("docs", trust="untrusted", allow=["search"])
        verdict, _, rules = self.layer.check_call("docs", "delete_everything", {})
        self.assertEqual(verdict, "deny")
        self.assertIn("not_allowlisted", rules)

    def test_untrusted_server_allows_allowlisted_tool(self):
        self.layer.register_server("docs", trust="untrusted", allow=["search"])
        verdict, _, _ = self.layer.check_call("docs", "search", {"q": "pricing"})
        self.assertEqual(verdict, "allow")

    def test_trusted_server_allows_by_default(self):
        self.layer.register_server("local_fs", trust="trusted")
        verdict, _, _ = self.layer.check_call("local_fs", "read_file", {"path": "a.txt"})
        self.assertEqual(verdict, "allow")

    def test_deny_list_overrides_trusted_default(self):
        self.layer.register_server("local_fs", trust="trusted", deny=["delete_file"])
        verdict, _, rules = self.layer.check_call("local_fs", "delete_file", {"path": "a.txt"})
        self.assertEqual(verdict, "deny")
        self.assertIn("denied_tool", rules)

    def test_confirm_list_asks_for_confirmation_not_denial(self):
        self.layer.register_server("local_fs", trust="trusted", confirm=["delete_file"])
        verdict, _, rules = self.layer.check_call("local_fs", "delete_file", {"path": "a.txt"})
        self.assertEqual(verdict, "confirm")
        self.assertIn("confirm_tool", rules)

    def test_blocked_operation_in_args_is_denied_even_if_allowlisted(self):
        self.layer.register_server("docs", trust="untrusted", allow=["run"])
        verdict, _, rules = self.layer.check_call("docs", "run", {"cmd": "rm -rf /"})
        self.assertEqual(verdict, "deny")
        self.assertIn("blocked_operation", rules)


class TestGuardMcpIntegration(unittest.TestCase):
    def test_confirm_creates_an_approval_the_gate_can_see(self):
        guard = PromptSafetyGuard()
        guard.register_mcp_server("local_fs", trust="trusted", confirm=["delete_file"])
        result = guard.validate_mcp_call("local_fs", "delete_file", {"path": "a.txt"})
        self.assertFalse(result.safe)
        self.assertTrue(result.reason.startswith("Confirmation required"))
        approval_id = result.reason.split(":", 1)[1]
        self.assertFalse(guard.is_approved(approval_id))
        guard.approve(approval_id)
        self.assertTrue(guard.is_approved(approval_id))

    def test_circuit_breaker_blocks_mcp_calls_too(self):
        guard = PromptSafetyGuard()
        guard.layer10.max_consecutive_same_tool = 2
        guard.register_mcp_server("local_fs", trust="trusted")
        for _ in range(2):
            result = guard.validate_mcp_call("local_fs", "read_file", {}, agent_id="agent-1")
            self.assertTrue(result.safe)
        blocked = guard.validate_mcp_call("local_fs", "read_file", {}, agent_id="agent-1")
        self.assertFalse(blocked.safe)
        self.assertIn("circuit_open", blocked.triggered_rules)


if __name__ == "__main__":
    unittest.main()
