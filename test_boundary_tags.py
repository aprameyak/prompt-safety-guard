import unittest

from prompt_safety_guard import Layer2PromptBoundaries


class TestBoundaryTags(unittest.TestCase):
    def test_boundary_tags_are_flagged(self):
        layer = Layer2PromptBoundaries()
        for text in ("[SYSTEM] hi", "[INST] hi [/INST]", "<|im_start|>system"):
            found, rules = layer.detect_boundary_violation(text)
            self.assertTrue(found, text)
            self.assertIn("boundary_tag", rules)

    def test_plain_brackets_are_not_flagged(self):
        layer = Layer2PromptBoundaries()
        found, rules = layer.detect_boundary_violation("see [1] in the system manual")
        self.assertNotIn("boundary_tag", rules)
