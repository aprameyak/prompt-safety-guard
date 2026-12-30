import unittest

from prompt_safety_guard import Layer14InterAgentAuth, PromptSafetyGuard


class TestLayer14InterAgentAuth(unittest.TestCase):
    def setUp(self):
        self.layer = Layer14InterAgentAuth()
        self.layer.register_agent("agent-a", "secret-a")

    def test_valid_signature_verifies(self):
        sig = self.layer.sign_message("agent-a", "hello")
        self.assertTrue(self.layer.verify_message("agent-a", "hello", sig))

    def test_tampered_message_fails(self):
        sig = self.layer.sign_message("agent-a", "hello")
        self.assertFalse(self.layer.verify_message("agent-a", "goodbye", sig))

    def test_wrong_signature_fails(self):
        self.assertFalse(self.layer.verify_message("agent-a", "hello", "deadbeef"))

    def test_unregistered_agent_fails(self):
        self.assertFalse(self.layer.verify_message("agent-z", "hello", "anything"))

    def test_signing_unregistered_agent_raises(self):
        with self.assertRaises(ValueError):
            self.layer.sign_message("agent-z", "hello")

    def test_empty_registration_raises(self):
        with self.assertRaises(ValueError):
            self.layer.register_agent("", "secret")
        with self.assertRaises(ValueError):
            self.layer.register_agent("agent-b", "")

    def test_one_agent_cannot_verify_with_anothers_secret(self):
        self.layer.register_agent("agent-b", "secret-b")
        sig = self.layer.sign_message("agent-a", "hello")
        self.assertFalse(self.layer.verify_message("agent-b", "hello", sig))


class TestGuardIntegration(unittest.TestCase):
    def test_validate_agent_message(self):
        guard = PromptSafetyGuard()
        guard.register_agent("agent-a", "secret-a")
        sig = guard.sign_agent_message("agent-a", "do the thing")
        result = guard.validate_agent_message("agent-a", "do the thing", sig)
        self.assertTrue(result.safe)

        bad = guard.validate_agent_message("agent-a", "do the thing", "wrong")
        self.assertFalse(bad.safe)
        self.assertIn("unverified_agent_message", bad.triggered_rules)


if __name__ == "__main__":
    unittest.main()
