#!/usr/bin/env python3
"""Prove the custom data identifier regexes with macie2 test-custom-data-identifier.

TestCustomDataIdentifier evaluates a regex + keywords against sample text and
returns only a match count; it creates nothing. Positive samples use the exact
labeled line formats data/generate.py plants (inside the same indented
JSON shape); negative controls must produce 0. Output is a counts table, never the
sample text.

The patterns below must equal the ones in stacks/ai/custom_identifiers.tf
(scripts/tests/test_prove_custom_identifiers.py checks that offline).

Run: ~/.venvs/vca/bin/python -I scripts/prove_custom_identifiers.py
Exit status is non-zero if any sample's matchCount differs from the expected count.
"""
import sys

REGION = "us-east-1"

# name -> (regex, keywords, maximum_match_distance); keep equal to custom_identifiers.tf
IDENTIFIERS = {
    "routing_number": (r"\b[0-9]{9}\b", ["routing number", "routing"], 30),
    "commercial_member_id": (r"\b[A-Z]{3}[0-9]{9}\b", ["member id"], 40),
}

# Synthetic values only. None is a real account, card, plan or routing number.
ROUTING = "Bank routing number: 111222333"
MEMBER = "Member ID (commercial plan): QWE123456789"
BANK_10 = "Bank account: 1234567890"
BANK_13 = "Bank account: 1234567890123"
BANK_17 = "Bank account: 12345678901234567"
CARD = "Card number: 4000000000000002"
MBI = "Health insurance ID (Medicare beneficiary identifier): 1EG4-TE5-MK73"


def obj(*pairs):
    """Indented JSON object text, the way data/generate.py writes claims."""
    body = ",\n".join(f'  "{k}": "{v}"' for k, v in pairs)
    return "{\n" + body + "\n}\n"


NOTE = ("adjuster_note", "File routed to the processing queue.")
FULL = obj(
    ("adjuster_note", "File routed to the processing queue."),
    ("bank_account", BANK_13),
    ("card_number", CARD),
    ("claim_number", "CLM-2025-000009"),
    ("health_id_commercial", MEMBER),
    ("health_id_mbi", MBI),
    ("loss_date", "2025-03-14"),
    ("policy_number", "POL-AB-123456"),
    ("routing_number", ROUTING),
)

# (identifier, label, sample text, expected matchCount)
SAMPLES = [
    # routing_number
    ("routing_number", "positive: planted routing line", obj(("routing_number", ROUTING)), 1),
    ("routing_number", "positive: whole planted claim", FULL, 1),
    ("routing_number", "negative: 10-digit bank account line", obj(("bank_account", BANK_10)), 0),
    ("routing_number", "negative: 13-digit bank account line", obj(("bank_account", BANK_13)), 0),
    ("routing_number", "negative: 17-digit bank account line", obj(("bank_account", BANK_17)), 0),
    ("routing_number", "negative: 16-digit card line", obj(("card_number", CARD)), 0),
    ("routing_number", "negative: MBI-style line", obj(("health_id_mbi", MBI)), 0),
    ("routing_number", "negative: commercial member ID line", obj(("health_id_commercial", MEMBER)), 0),
    ("routing_number", "negative: 9 digits, no routing keyword", obj(("adjuster_note", "Reference 111222333 logged.")), 0),
    ("routing_number", "negative: keyword farther than 30 chars from the 9 digits",
     obj(("routing_number", "Bank routing number: " + "x" * 40 + " 111222333")), 0),
    ("routing_number", "negative: 9 digits inside a longer digit run near the keyword",
     obj(("routing_number", "Bank routing number: 1111222333")), 0),
    # commercial_member_id
    ("commercial_member_id", "positive: planted member ID line", obj(("health_id_commercial", MEMBER)), 1),
    ("commercial_member_id", "positive: whole planted claim", FULL, 1),
    ("commercial_member_id", "negative: 3 letters + 9 digits, no 'member id' nearby",
     obj(("adjuster_note", "Reference ABC123456789 logged.")), 0),
    ("commercial_member_id", "negative: MBI-style line", obj(("health_id_mbi", MBI)), 0),
    ("commercial_member_id", "negative: 16-digit card line", obj(("card_number", CARD)), 0),
    ("commercial_member_id", "negative: 13-digit bank account line", obj(("bank_account", BANK_13)), 0),
    ("commercial_member_id", "negative: routing number line", obj(("routing_number", ROUTING)), 0),
    ("commercial_member_id", "negative: lowercase letters after 'member id'",
     obj(("health_id_commercial", "Member ID (commercial plan): qwe123456789")), 0),
    ("commercial_member_id", "negative: 4 letters + 9 digits after 'member id'",
     obj(("health_id_commercial", "Member ID (commercial plan): QWER123456789")), 0),
]


def evaluate(macie):
    """Return [(identifier, label, expected, actual)]; actual is matchCount or an error string."""
    rows = []
    for ident, label, text, expected in SAMPLES:
        regex, keywords, distance = IDENTIFIERS[ident]
        try:
            actual = macie.test_custom_data_identifier(
                regex=regex, keywords=keywords, maximumMatchDistance=distance, sampleText=text
            )["matchCount"]
        except Exception as exc:  # report, do not abort: the table must be complete
            actual = f"ERROR {type(exc).__name__}"
        rows.append((ident, label, expected, actual))
    return rows


def main():
    import boto3

    rows = evaluate(boto3.Session(region_name=REGION).client("macie2"))
    print(f"{'identifier':<22}{'sample':<68}{'expected':>9}{'matchCount':>11}  result")
    bad = 0
    for ident, label, expected, actual in rows:
        ok = actual == expected
        bad += not ok
        print(f"{ident:<22}{label:<68}{expected:>9}{str(actual):>11}  {'PASS' if ok else 'FAIL'}")
    print(f"\n{len(rows) - bad}/{len(rows)} as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
