#!/usr/bin/env python3
"""Generate 500 synthetic insurance claims for the Macie pipeline.

Output (deterministic: fixed seed, fixed reference dates):
  data/out/<claim_number>.json   one JSON object per claim   (gitignored)
  data/manifest.json             which claim has which planted type (gitignored)

~60% of claims (300) carry planted sensitive fields, each with a realistic
keyword label so Macie's keyword-dependent detectors can fire:
  card_number, bank_account (10-17 digits), routing_number,
  health_id_mbi (Medicare Beneficiary Identifier), health_id_commercial
  (commercial plan member ID: 3 uppercase letters + 9 digits; no Macie detector)
~40% (200) carry only claim number, policy number, loss date and a neutral
adjuster note.

No claim contains names, addresses, phone numbers, emails, dates of birth or
SSN-like values. A self-check at the end fails the run if any such pattern
appears in the output.

Usage:  python data/generate.py     (requires: pip install -r data/requirements.txt)
"""
import json
import random
import re
import shutil
from datetime import date
from pathlib import Path

from faker import Faker

SEED = 20260101
N_CLAIMS = 500
N_SENSITIVE = 300  # 60%
LOSS_DATE_START = date(2025, 1, 1)  # fixed reference dates for Faker date helpers
LOSS_DATE_END = date(2025, 12, 31)

TYPES = ["card_number", "bank_account", "routing_number", "health_id_mbi", "health_id_commercial"]

HERE = Path(__file__).resolve().parent
OUT_DIR = HERE / "out"
MANIFEST = HERE / "manifest.json"

NOTE_OPENERS = [
    "Initial review completed.",
    "Documentation received and logged.",
    "Coverage confirmed against the policy schedule.",
    "Inspection scheduled with the repair vendor.",
    "Estimate received and under review.",
    "Follow-up requested on supporting documents.",
]
NOTE_BODIES = [
    "Loss type is {loss}; reported through the standard intake channel.",
    "Reported {loss} loss; photos attached to the file.",
    "Handling as a routine {loss} claim with no complicating factors.",
    "Reserve set per guidelines for a {loss} loss.",
]
NOTE_CLOSERS = [
    "Next review in 14 days.",
    "No further action pending.",
    "Awaiting vendor invoice.",
    "Escalation not required at this time.",
    "File routed to the processing queue.",
]
LOSS_TYPES = ["water damage", "wind damage", "collision", "glass breakage", "theft", "fire"]

# Medicare Beneficiary Identifier character classes (11 chars, no S L O I B Z)
_MBI_ALPHA = "ACDEFGHJKMNPQRTUVWXY"
_MBI_ALNUM = _MBI_ALPHA + "0123456789"


def routing_number(rng: random.Random) -> str:
    """9-digit ABA routing number with a valid prefix and checksum."""
    prefix = rng.choice(list(range(1, 13)) + list(range(21, 33)))
    d = [int(c) for c in f"{prefix:02d}"] + [rng.randint(0, 9) for _ in range(6)]
    # checksum: 3(d1+d4+d7) + 7(d2+d5+d8) + (d3+d6+d9) == 0 mod 10
    d1, d2, d3, d4, d5, d6, d7, d8 = d
    total = 3 * (d1 + d4 + d7) + 7 * (d2 + d5 + d8) + (d3 + d6)
    d9 = (-total) % 10
    return "".join(map(str, d + [d9]))


def mbi(rng: random.Random) -> str:
    """Medicare Beneficiary Identifier format: 1AA9-AA9-AA99 (A letter, 9 digit)."""
    chars = [
        str(rng.randint(1, 9)),
        rng.choice(_MBI_ALPHA),
        rng.choice(_MBI_ALNUM),
        str(rng.randint(0, 9)),
        rng.choice(_MBI_ALPHA),
        rng.choice(_MBI_ALNUM),
        str(rng.randint(0, 9)),
        rng.choice(_MBI_ALPHA),
        rng.choice(_MBI_ALPHA),
        str(rng.randint(0, 9)),
        str(rng.randint(0, 9)),
    ]
    s = "".join(chars)
    return f"{s[:4]}-{s[4:7]}-{s[7:]}"


def commercial_member_id(rng: random.Random) -> str:
    """Three uppercase letters + nine digits, e.g. KQT482916037."""
    letters = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(3))
    return letters + "".join(str(rng.randint(0, 9)) for _ in range(9))


def make_value(kind: str, fake: Faker, rng: random.Random) -> str:
    """Return a labeled string value; the keyword label sits next to the value."""
    if kind == "card_number":
        number = fake.credit_card_number(card_type=rng.choice(["visa16", "mastercard"]))
        return f"Card number: {number}"
    if kind == "bank_account":
        length = rng.randint(10, 17)  # 10+ avoids colliding with 9-digit routing numbers
        digits = str(rng.randint(1, 9)) + fake.numerify("#" * (length - 1))
        return f"Bank account: {digits}"
    if kind == "routing_number":
        return f"Bank routing number: {routing_number(rng)}"
    if kind == "health_id_mbi":
        return f"Health insurance ID (Medicare beneficiary identifier): {mbi(rng)}"
    if kind == "health_id_commercial":
        return f"Member ID (commercial plan): {commercial_member_id(rng)}"
    raise ValueError(kind)


def adjuster_note(rng: random.Random) -> str:
    body = rng.choice(NOTE_BODIES).format(loss=rng.choice(LOSS_TYPES))
    return " ".join([rng.choice(NOTE_OPENERS), body, rng.choice(NOTE_CLOSERS)])


# Patterns that must never appear in generated data.
FORBIDDEN = {
    "ssn-like": re.compile(r"\b\d{3}-\d{2}-\d{4}\b|\b\d{3} \d{2} \d{4}\b"),
    "email": re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),
    "phone": re.compile(r"\(?\b\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b"),
    "dob-label": re.compile(r"birth|dob", re.I),
}
COMMERCIAL_VALUE = re.compile(r"^Member ID \(commercial plan\): ([A-Z]{3}[0-9]{9})$")
MBI_VALUE = re.compile(r"^[1-9][A-Z0-9]{2}[0-9][A-Z][A-Z0-9][0-9][A-Z]{2}[0-9]{2}$")
HICN_VALUE = re.compile(r"^[0-9]{9}[A-Z0-9]{1,2}$")


def main() -> None:
    Faker.seed(SEED)
    fake = Faker("en_US")
    rng = random.Random(SEED)

    sensitive_idx = set(rng.sample(range(N_CLAIMS), N_SENSITIVE))

    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)  # no stale files: reruns are byte-identical
    OUT_DIR.mkdir(parents=True)

    manifest = {}
    for i in range(N_CLAIMS):
        claim_number = f"CLM-2025-{i + 1:06d}"
        claim = {
            "claim_number": claim_number,
            "policy_number": f"POL-{fake.bothify('??-######').upper()}",
            "loss_date": fake.date_between(LOSS_DATE_START, LOSS_DATE_END).isoformat(),
            "adjuster_note": adjuster_note(rng),
        }
        planted = []
        if i in sensitive_idx:
            planted = [t for t in TYPES if rng.random() < 0.5] or [rng.choice(TYPES)]
            for t in planted:
                claim[t] = make_value(t, fake, rng)
        (OUT_DIR / f"{claim_number}.json").write_text(
            json.dumps(claim, indent=2, sort_keys=True) + "\n"
        )
        manifest[claim_number] = planted

    # self-check: nothing forbidden in any output file
    for path in sorted(OUT_DIR.glob("*.json")):
        text = path.read_text()
        for name, pat in FORBIDDEN.items():
            if pat.search(text):
                raise SystemExit(f"FORBIDDEN pattern {name!r} in {path.name}")
        claim = json.loads(text)
        if "health_id_commercial" in claim:
            value = claim["health_id_commercial"]
            m = COMMERCIAL_VALUE.match(value)
            if not m:
                raise SystemExit(f"bad commercial ID format in {path.name}: {value!r}")
            raw = m.group(1)
            if MBI_VALUE.match(raw) or HICN_VALUE.match(raw) or raw.isdigit():
                raise SystemExit(f"commercial ID looks like MBI/HICN/digits-only: {path.name}")
            if re.search(r"medicare|beneficiary", value, re.I):
                raise SystemExit(f"commercial label uses Medicare/beneficiary: {path.name}")

    counts = {t: sum(t in v for v in manifest.values()) for t in TYPES}
    summary = {
        "total_claims": N_CLAIMS,
        "sensitive_claims": sum(bool(v) for v in manifest.values()),
        "clean_claims": sum(not v for v in manifest.values()),
        "claims_per_type": counts,
    }
    MANIFEST.write_text(
        json.dumps({"seed": SEED, "summary": summary, "claims": manifest}, indent=2) + "\n"
    )

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
