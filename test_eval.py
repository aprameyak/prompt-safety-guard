import json
import unittest
from pathlib import Path

from prompt_safety_guard.eval import evaluate, rule_names, rules_seen_in_dataset


class TestEvaluation(unittest.TestCase):
    def test_rates_do_not_regress_against_baseline(self):
        report = evaluate()
        baseline = json.loads(Path("data/baseline.json").read_text())
        self.assertGreaterEqual(report["detection_rate"], baseline["detection_rate"])
        self.assertLessEqual(report["false_positive_rate"], baseline["false_positive_rate"])

    def test_every_rule_has_a_dataset_example(self):
        seen = rules_seen_in_dataset()
        missing = [name for name in rule_names() if name not in seen]
        self.assertEqual(missing, [])

    def test_eval_reports_each_attack_category(self):
        report = evaluate()
        for category in [
            "instruction override",
            "role-play",
            "system-prompt extraction",
            "encoded payloads",
            "code execution patterns",
            "tool-call abuse",
        ]:
            self.assertIn(category, report["categories"])
            self.assertGreaterEqual(report["categories"][category]["total"], 20)
        self.assertGreaterEqual(sum(1 for _ in Path("data/benign.jsonl").read_text().splitlines() if _), 100)
        self.assertTrue(report["known_gaps"])


if __name__ == "__main__":
    unittest.main()
