import unittest

from prompt_safety_guard import Layer3OutputFiltering


class TestTokenFormats(unittest.TestCase):
    def test_tokens_are_redacted(self):
        layer = Layer3OutputFiltering()
        cases = {
            "gitlab_token": "glpat-" + "a" * 20,
            "npm_token": "npm_" + "a" * 36,
            "huggingface_token": "hf_" + "a" * 34,
            "google_oauth_token": "ya29." + "a" * 30,
            "bearer_token": "Bearer " + "a" * 24,
        }
        for rule, value in cases.items():
            safe, filtered, rules = layer.filter("value " + value)
            self.assertFalse(safe)
            self.assertIn(rule, rules)
            self.assertNotIn(value, filtered)
