import unittest

from prompt_safety_guard import Layer11OutputVerifier, PromptSafetyGuard


class TestLayer11OutputVerifier(unittest.TestCase):
    def setUp(self):
        self.layer = Layer11OutputVerifier()

    def test_claim_about_a_tool_that_actually_ran_is_not_flagged(self):
        safe, rules = self.layer.verify_against_tool_log(
            "I've sent the email.", called_tools=["send_email"],
            claim_phrases={"send_email": ["i've sent", "email has been sent"]},
        )
        self.assertTrue(safe)
        self.assertEqual(rules, [])

    def test_claim_about_a_tool_that_never_ran_is_flagged(self):
        safe, rules = self.layer.verify_against_tool_log(
            "I've sent the email.", called_tools=[],
            claim_phrases={"send_email": ["i've sent", "email has been sent"]},
        )
        self.assertFalse(safe)
        self.assertIn("unverified_claim:send_email", rules)

    def test_schema_passes_with_required_keys(self):
        safe, reason, rules = self.layer.verify_schema('{"name": "a", "age": 1}', ["name", "age"])
        self.assertTrue(safe)

    def test_schema_fails_on_missing_key(self):
        safe, reason, rules = self.layer.verify_schema('{"name": "a"}', ["name", "age"])
        self.assertFalse(safe)
        self.assertIn("missing:age", rules)

    def test_schema_fails_on_invalid_json(self):
        safe, reason, rules = self.layer.verify_schema("not json", ["name"])
        self.assertFalse(safe)
        self.assertIn("invalid_json", rules)

    def test_constraints_require_and_forbid_content(self):
        safe, rules = self.layer.verify_constraints(
            "The answer is 42.", must_contain=["42"], must_not_contain=["secret"]
        )
        self.assertTrue(safe)

        safe, rules = self.layer.verify_constraints(
            "The secret is 42.", must_contain=["pi"], must_not_contain=["secret"]
        )
        self.assertFalse(safe)
        self.assertIn("missing_required:pi", rules)
        self.assertIn("forbidden_present:secret", rules)


class TestGuardOutputVerifierIntegration(unittest.TestCase):
    def test_guard_flags_unverified_claim(self):
        guard = PromptSafetyGuard()
        result = guard.verify_output_claims(
            "Done, I deleted the file.", called_tools=[],
            claim_phrases={"delete_file": ["i deleted"]},
        )
        self.assertFalse(result.safe)
        self.assertIn("unverified_claim:delete_file", result.triggered_rules)


if __name__ == "__main__":
    unittest.main()
