#!/usr/bin/env python3
"""Offline tests for the guardrail regex filters in stacks/ai/guardrail_patterns.json.

No AWS, no boto3. Terraform reads the same JSON file, so what is tested here is
what is deployed. Values below are synthetic; none is a real identifier.

Two layers:
  1. Committed samples (always run): positives built in the exact planted shapes
     from data/generate.py, and negatives that include the real claim_number and
     policy_number shapes, the other planted types (card, bank account, routing
     number) and ordinary adjuster-note text.
  2. Local-data sweep (runs only when the gitignored data/out and
     data/manifest.json exist): every planted MBI / commercial value must match
     its regex, and neither regex may match any other field of any claim, in
     particular claim_number, policy_number and the notes of claims that carry
     no planted value. Only counts are asserted or printed.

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


NEGATIVES = [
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
    "55556666777",                          # digits only
    "Member ID (commercial plan): AB12",    # truncated
    "1SA9-AA9-AA99",                        # S is not an MBI letter
    "1AA9-AA9-AA9",                         # too short
    "123-45-6789",                          # SSN-shaped, never planted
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

    def test_no_bare_nine_digit_routing_pattern(self):
        for k, v in PATTERNS.items():
            with self.subTest(k=k):
                self.assertNotIn(v["pattern"], (r"\d{9}", r"[0-9]{9}", r"\b\d{9}\b", r"\b[0-9]{9}\b"))
        self.assertEqual(set(PATTERNS), {"mbi", "commercial_member_id"})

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

    def test_each_regex_ignores_the_other_planted_type(self):
        rng = random.Random(11)
        for _ in range(500):
            self.assertIsNone(RX["mbi"].search(commercial_line(make_commercial(rng))))
            self.assertIsNone(RX["commercial_member_id"].search(mbi_line(make_mbi(rng))))

    def test_negatives(self):
        for text in NEGATIVES:
            for name, rx in RX.items():
                with self.subTest(text_len=len(text), regex=name):
                    self.assertIsNone(rx.search(text))


@unittest.skipUnless(OUT.is_dir() and MANIFEST.is_file(), "local generated data not present")
class LocalSweep(unittest.TestCase):
    def test_planted_values_match_and_everything_else_does_not(self):
        manifest = json.loads(MANIFEST.read_text())["claims"]
        tallies = {"mbi_planted": 0, "mbi_hit": 0, "com_planted": 0, "com_hit": 0,
                   "other_fields": 0, "other_hits": 0, "cleared_objects": 0, "cleared_hits": 0}
        for path in sorted(OUT.glob("*.json")):
            claim = json.loads(path.read_text())
            planted = manifest[claim["claim_number"]]
            if not planted:
                tallies["cleared_objects"] += 1
                if any(rx.search(path.read_text()) for rx in RX.values()):
                    tallies["cleared_hits"] += 1
            for field, value in claim.items():
                if field == "health_id_mbi":
                    tallies["mbi_planted"] += 1
                    tallies["mbi_hit"] += bool(RX["mbi"].search(value))
                    tallies["other_hits"] += bool(RX["commercial_member_id"].search(value))
                elif field == "health_id_commercial":
                    tallies["com_planted"] += 1
                    tallies["com_hit"] += bool(RX["commercial_member_id"].search(value))
                    tallies["other_hits"] += bool(RX["mbi"].search(value))
                else:
                    tallies["other_fields"] += 1
                    tallies["other_hits"] += any(rx.search(value) for rx in RX.values())
        print("\nlocal sweep counts:", json.dumps(tallies, sort_keys=True))
        self.assertGreater(tallies["mbi_planted"], 0)
        self.assertGreater(tallies["com_planted"], 0)
        self.assertEqual(tallies["mbi_hit"], tallies["mbi_planted"])
        self.assertEqual(tallies["com_hit"], tallies["com_planted"])
        self.assertEqual(tallies["other_hits"], 0)
        self.assertEqual(tallies["cleared_hits"], 0)


if __name__ == "__main__":
    unittest.main()
