#!/usr/bin/env python3
"""Offline tests for the guardrail regex filters in stacks/ai/guardrail_patterns.json.

No AWS, no boto3. Terraform reads the same JSON file, so what is tested here is
what is deployed. Values below are synthetic; none is a real identifier.

Three patterns: mbi, commercial_member_id and digit_run ([0-9]{9,17}, added to
catch bare bank-account-style and routing-style numbers that the built-in entities
miss without keyword context).

Two layers:
  1. Committed samples (always run): positives built in the exact planted shapes
     from data/generate.py, and negatives that include the real claim_number and
     policy_number shapes, ordinary notes and dates.
  2. Local-data sweep (runs only when the gitignored data/out and
     data/manifest.json exist): every planted MBI / commercial value must match its
     regex; the digit-run regex must match every planted card, bank account, routing
     and commercial value; and no pattern may match any non-planted field of any
     claim or any cleared object. Only counts are asserted or printed.

Run: python -I -B scripts/tests/test_guardrail_patterns.py
"""
import json
import random
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATTERNS = json.loads((ROOT / "stacks" / "ai" / "guardrail_patterns.json").read_text())
RX = {k: re.compile(v["pattern"]) for k, v in PATTERNS.items()}
LEGACY = ("mbi", "commercial_member_id")
OUT = ROOT / "data" / "out"
MANIFEST = ROOT / "data" / "manifest.json"

# Mirrors data/generate.py (character classes and shapes); kept local so this test
# needs no Faker.
MBI_ALPHA = "ACDEFGHJKMNPQRTUVWXY"
MBI_ALNUM = MBI_ALPHA + "0123456789"


def make_mbi(rng):
    c = [
        str(rng.randint(1, 9)), rng.choice(MBI_ALPHA), rng.choice(MBI_ALNUM), str(rng.randint(0, 9)),
        rng.choice(MBI_ALPHA), rng.choice(MBI_ALNUM), str(rng.randint(0, 9)),
        rng.choice(MBI_ALPHA), rng.choice(MBI_ALPHA), str(rng.randint(0, 9)), str(rng.randint(0, 9)),
    ]
    s = "".join(c)
    return f"{s[:4]}-{s[4:7]}-{s[7:]}"


def make_commercial(rng):
    return "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(3)) + "".join(
        str(rng.randint(0, 9)) for _ in range(9)
    )


# Planted line shapes, as they sit in the generated JSON values.
def mbi_line(v):
    return f"Health insurance ID (Medicare beneficiary identifier): {v}"


def commercial_line(v):
    return f"Member ID (commercial plan): {v}"


# Must not match the MBI or commercial member ID regexes (the digit-run regex is
# deliberately broader and has its own lists below).
LEGACY_NEGATIVES = [
    # real claim_number / policy_number shapes (CLM-2025-NNNNNN, POL-XX-NNNNNN)
    "CLM-2025-000001", "CLM-2025-000200", "CLM-2025-000500",
    "POL-AB-123456", "POL-ZQ-000001", "POL-XY-987654",
    "claim_number CLM-2025-000123 under policy POL-QW-246810",
    # ordinary adjuster-note text
    "Initial review completed. Loss type is water damage; reported through the standard intake channel. Next review in 14 days.",
    "Coverage confirmed against the policy schedule. Reserve set per guidelines for a theft loss. Awaiting vendor invoice.",
    # other planted types must not trip these two regexes
    "Card number: 4111111111111111",
    "Bank account: 1234567890123",
    "Bank account: 98765432109876543",
    "Bank routing number: 111222333",
    # near-misses
    "member id kqt482916037",               # lowercase
    "AB123456789",                          # two letters
    "ABC12345678",                          # eight digits
    "123456789012",                         # digits only
    "Member ID (commercial plan): AB12",    # truncated
    "1SA9-AA9-AA99",                        # S is not an MBI letter
    "1AA9-AA9-AA9",                         # too short
    "123-45-6789",                          # SSN-shaped, never planted
]

# Must NOT match the digit-run regex: claim and policy shapes, dates, short numbers,
# separated numbers.
DIGIT_RUN_NEGATIVES = [
    "CLM-2025-000001", "CLM-2025-000500", "POL-AB-123456", "POL-ZQ-000001",
    "claim_number CLM-2025-000123 under policy POL-QW-246810",
    "2025-12-31", "2025-01-05", "2025-12-31T23:59:59Z", "20251231",
    "Next review in 14 days.", "Reserve set per guidelines for a theft loss.",
    "12345678",                       # 8 digits
    "555-123-4567",                   # phone with hyphens
    "4111 1111 1111 1111",            # card with spaces (known evasion)
    "4111-1111-1111-1111",            # card with hyphens (known evasion)
    "021 000 021", "021-000-021",     # routing with separators (known evasion)
    "1,234,567,890",
]

# MUST match the digit-run regex.
DIGIT_RUN_POSITIVES = [
    "4111111111111111", "021000021", "1234567890", "1234567890123", "12345678901234567",
    "The figure 4829163015 was noted in the file last week.",
    "Bank account: 1234567890123", "Bank routing number: 111222333",
    "Member ID (commercial plan): QWE123456789",
    # not the intended target, but blocked too (documented trade-off)
    "5551234567", "1730900000", "20251231235959", "ABC123456789",
]


class Patterns(unittest.TestCase):
    def test_constraints_of_the_guardrail_regex_dialect(self):
        # docs: 1-500 chars; no lookaround support
        for k, v in PATTERNS.items():
            with self.subTest(k=k):
                self.assertTrue(1 <= len(v["pattern"]) <= 500)
                self.assertTrue(1 <= len(v["name"]) <= 100)
                self.assertTrue(1 <= len(v["description"]) <= 1000)
                self.assertNotRegex(v["pattern"], r"\(\?(=|!|<=|<!)")

    def test_pattern_set_and_digit_run_definition(self):
        self.assertEqual(set(PATTERNS), {"mbi", "commercial_member_id", "digit_run"})
        self.assertEqual(PATTERNS["digit_run"]["pattern"], "[0-9]{9,17}")
        # the measured candidate: no boundary, no lookaround; never a 9-only routing regex
        for k, v in PATTERNS.items():
            with self.subTest(k=k):
                self.assertNotIn(v["pattern"], (r"\d{9}", r"[0-9]{9}", r"\b\d{9}\b", r"\b[0-9]{9}\b"))
        self.assertNotIn(r"\b", PATTERNS["digit_run"]["pattern"])

    def test_positives_planted_shapes(self):
        rng = random.Random(7)
        for _ in range(500):
            m, c = make_mbi(rng), make_commercial(rng)
            self.assertRegex(m, RX["mbi"])
            self.assertRegex(mbi_line(m), RX["mbi"])
            self.assertRegex(c, RX["commercial_member_id"])
            self.assertRegex(commercial_line(c), RX["commercial_member_id"])
        # unhyphenated MBI is also caught
        self.assertRegex("1AC4DE5FG67", RX["mbi"])
        # embedded in a sentence, the way a user would type it
        self.assertRegex("is member id QWE123456789 on file?", RX["commercial_member_id"])

    def test_each_legacy_regex_ignores_the_other_planted_type(self):
        rng = random.Random(11)
        for _ in range(500):
            self.assertIsNone(RX["mbi"].search(commercial_line(make_commercial(rng))))
            self.assertIsNone(RX["commercial_member_id"].search(mbi_line(make_mbi(rng))))

    def test_legacy_negatives(self):
        for text in LEGACY_NEGATIVES:
            for name in LEGACY:
                with self.subTest(text_len=len(text), regex=name):
                    self.assertIsNone(RX[name].search(text))

    def test_digit_run_positives_and_negatives(self):
        for text in DIGIT_RUN_POSITIVES:
            with self.subTest(positive_len=len(text)):
                self.assertRegex(text, RX["digit_run"])
        for text in DIGIT_RUN_NEGATIVES:
            with self.subTest(negative_len=len(text)):
                self.assertIsNone(RX["digit_run"].search(text))

    def test_digit_run_ignores_mbi_values(self):
        # MBI values (digits are never 9 in a row) are the MBI regex's job
        rng = random.Random(3)
        for _ in range(500):
            self.assertIsNone(RX["digit_run"].search(mbi_line(make_mbi(rng))))

    def test_digit_run_known_evasions_are_documented(self):
        # separators that leave no run of 9+ digits evade it; the description says so
        self.assertIn("separators", PATTERNS["digit_run"]["description"])
        self.assertIsNone(RX["digit_run"].search("4111 1111 1111 1111"))
        self.assertIsNone(RX["digit_run"].search("４１１１１１１１１１"))  # full-width digits


@unittest.skipUnless(OUT.is_dir() and MANIFEST.is_file(), "local generated data not present")
class LocalSweep(unittest.TestCase):
    def test_planted_values_match_and_everything_else_does_not(self):
        manifest = json.loads(MANIFEST.read_text())["claims"]
        planted_types = {"card_number", "bank_account", "routing_number", "health_id_mbi", "health_id_commercial"}
        t = {k: 0 for k in (
            "mbi_planted", "mbi_hit", "com_planted", "com_hit", "legacy_cross_hits",
            "digit_planted", "digit_hit", "nonplanted_fields", "nonplanted_hits",
            "cleared_objects", "cleared_hits",
        )}
        for path in sorted(OUT.glob("*.json")):
            text = path.read_text()
            claim = json.loads(text)
            if not manifest[claim["claim_number"]]:
                t["cleared_objects"] += 1
                t["cleared_hits"] += any(rx.search(text) for rx in RX.values())
            for field, value in claim.items():
                if field == "health_id_mbi":
                    t["mbi_planted"] += 1
                    t["mbi_hit"] += bool(RX["mbi"].search(value))
                    t["legacy_cross_hits"] += bool(RX["commercial_member_id"].search(value))
                elif field == "health_id_commercial":
                    t["com_planted"] += 1
                    t["com_hit"] += bool(RX["commercial_member_id"].search(value))
                    t["legacy_cross_hits"] += bool(RX["mbi"].search(value))
                if field in planted_types - {"health_id_mbi"}:
                    t["digit_planted"] += 1
                    t["digit_hit"] += bool(RX["digit_run"].search(value))
                if field not in planted_types:
                    t["nonplanted_fields"] += 1
                    t["nonplanted_hits"] += any(rx.search(value) for rx in RX.values())
        print("\nlocal sweep counts:", json.dumps(t, sort_keys=True))
        self.assertGreater(t["mbi_planted"], 0)
        self.assertEqual(t["mbi_hit"], t["mbi_planted"])
        self.assertEqual(t["com_hit"], t["com_planted"])
        self.assertEqual(t["legacy_cross_hits"], 0)
        # card, bank account, routing and commercial values are all 9+ digit runs
        self.assertEqual(t["digit_hit"], t["digit_planted"])
        self.assertEqual(t["nonplanted_hits"], 0)
        self.assertEqual(t["cleared_objects"], 200)
        self.assertEqual(t["cleared_hits"], 0)


if __name__ == "__main__":
    unittest.main()
