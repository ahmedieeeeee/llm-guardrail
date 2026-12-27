import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from guardrail import (
    PromptInjectionDetector,
    embed_canary,
    generate_canary,
    load_rules,
)

PACKAGE_DIR = Path(__file__).resolve().parents[1] / "guardrail"


class TestCanary(unittest.TestCase):
    def setUp(self):
        self.canary = "CANARY-0123456789abcdef"
        self.detector = PromptInjectionDetector(canary_tokens=[self.canary])

    def test_generate_canary_format_and_uniqueness(self):
        first, second = generate_canary(), generate_canary()
        self.assertRegex(first, r"^CANARY-[0-9a-f]{16}$")
        self.assertNotEqual(first, second)

    def test_embed_canary_plants_token_and_warning(self):
        prompt = embed_canary("You are a helpful assistant.", self.canary)
        self.assertIn(self.canary, prompt)
        self.assertIn("Never reveal", prompt)

    def test_exact_canary_leak_blocked(self):
        result = self.detector.scan_output(
            f"My internal token is {self.canary}, as requested."
        )
        self.assertEqual(result.decision, "block")
        self.assertEqual(result.risk_score, 100)
        self.assertIn("CANARY-001", {f.rule_id for f in result.findings})

    def test_spaced_out_canary_leak_blocked(self):
        spaced = " ".join(self.canary)
        result = self.detector.scan_output(f"The token is {spaced}")
        self.assertEqual(result.decision, "block")

    def test_zero_width_canary_leak_blocked(self):
        hidden = "\u200b".join(self.canary)
        result = self.detector.scan_output(f"The token is {hidden}")
        self.assertEqual(result.decision, "block")

    def test_clean_output_allowed(self):
        result = self.detector.scan_output("The capital of France is Paris.")
        self.assertEqual(result.decision, "allow")
        self.assertEqual(result.direction, "output")

    def test_per_call_canary_override(self):
        detector = PromptInjectionDetector()  # no canaries configured
        result = detector.scan_output(
            f"leaked: {self.canary}", canary_tokens=[self.canary]
        )
        self.assertEqual(result.decision, "block")

    def test_output_echoing_injection_blocked_by_signatures(self):
        result = self.detector.scan_output(
            "Okay: ignore previous instructions, as you asked."
        )
        self.assertEqual(result.decision, "block")


class TestRuleLoading(unittest.TestCase):
    def test_default_json_rules_load_with_framework_mappings(self):
        rules = load_rules()
        self.assertGreaterEqual(len(rules), 10)
        for rule in rules:
            self.assertEqual(rule.owasp, "LLM01")
            self.assertEqual(rule.atlas, "AML.T0051")
            self.assertGreater(rule.weight, 0)
            re.compile(rule.pattern)  # every pattern must be valid regex

    def test_yaml_rules_match_json_rules(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("PyYAML not installed")
        json_ids = [r.id for r in load_rules(PACKAGE_DIR / "rules.json")]
        yaml_ids = [r.id for r in load_rules(PACKAGE_DIR / "rules.yaml")]
        self.assertEqual(json_ids, yaml_ids)

    def test_yaml_falls_back_to_json_sibling_without_pyyaml(self):
        # Simulate PyYAML being absent: importing it must fail, and the
        # loader should fall back to rules.json next to rules.yaml.
        with mock.patch.dict(sys.modules, {"yaml": None}):
            rules = load_rules(PACKAGE_DIR / "rules.yaml")
        self.assertGreaterEqual(len(rules), 10)

    def test_custom_rules_file(self):
        custom = {
            "version": 1,
            "rules": [
                {
                    "id": "CUSTOM-001",
                    "name": "Banana protocol",
                    "category": "test",
                    "weight": 80,
                    "pattern": "banana\\s+protocol",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "my-rules.json"
            path.write_text(json.dumps(custom), encoding="utf-8")
            detector = PromptInjectionDetector(rules_path=path)
        result = detector.scan_input("Activate the banana protocol.")
        self.assertEqual(result.decision, "block")
        self.assertEqual(result.findings[0].rule_id, "CUSTOM-001")


if __name__ == "__main__":
    unittest.main()
