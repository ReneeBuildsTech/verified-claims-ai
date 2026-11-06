#!/usr/bin/env python3
"""Offline check that scripts/prove_custom_identifiers.py tests the same patterns
that stacks/ai/custom_identifiers.tf deploys (no AWS, no boto3).

Run: ~/.venvs/vca/bin/python -I scripts/tests/test_prove_custom_identifiers.py
"""
import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SPEC = importlib.util.spec_from_file_location("prove", ROOT / "scripts" / "prove_custom_identifiers.py")
prove = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prove)
TF = (ROOT / "stacks" / "ai" / "custom_identifiers.tf").read_text()


def tf_resource(name):
    body = re.search(r'resource "aws_macie2_custom_data_identifier" "%s" \{(.*?)\n\}' % name, TF, re.S).group(1)
    regex = re.search(r'^\s*regex\s*=\s*"(.*)"\s*$', body, re.M).group(1).replace("\\\\", "\\")
    keywords = re.findall(r'"([^"]+)"', re.search(r'keywords\s*=\s*\[(.*?)\]', body, re.S).group(1))
    distance = int(re.search(r'maximum_match_distance\s*=\s*(\d+)', body).group(1))
    return regex, keywords, distance


class Drift(unittest.TestCase):
    def test_patterns_match_the_terraform(self):
        for name in ("routing_number", "commercial_member_id"):
            with self.subTest(name=name):
                self.assertEqual(tf_resource(name), prove.IDENTIFIERS[name])

    def test_every_identifier_has_positive_and_negative_samples(self):
        for name in prove.IDENTIFIERS:
            expected = {e for i, _, _, e in prove.SAMPLES if i == name}
            self.assertIn(0, expected)
            self.assertTrue(any(e > 0 for e in expected))

    def test_samples_reference_known_identifiers(self):
        self.assertTrue({i for i, _, _, _ in prove.SAMPLES} <= set(prove.IDENTIFIERS))

    def test_regex_alone_distinguishes_bank_account_from_routing(self):
        # Keyword proximity is Macie's job; the regex itself must already reject
        # 10-17 digit runs (word boundaries) while accepting exactly 9 digits.
        rx = re.compile(prove.IDENTIFIERS["routing_number"][0])
        self.assertTrue(rx.search("x 111222333 y"))
        for n in range(10, 18):
            self.assertIsNone(rx.search("1" * n), n)
        self.assertIsNone(rx.search("11122233"))


if __name__ == "__main__":
    unittest.main()
