"""Strict parser for the numeric fields of Macie findings and discovery results.

Shared by lambda/handler.py (deployed in the same zip) and scripts/analyze_findings.py.

Why it exists: the same field has different JSON types in different places.
GetFindings returns integers; the discovery-result files in S3 serialize
customDataIdentifiers.totalCount and every detection `count` as digit STRINGS.
Anything that compares with `== 0` or `isinstance(x, int)` therefore behaves
differently for the two sources. Parse first, then apply any zero rule to the
parsed integer, so "0" and 0 are identical.

Error messages carry the field label and the offending TYPE, never the value.
"""
import re

# A count is a plain ASCII-digit string of at most this many characters, or an int
# below 10**MAX_DIGITS. 18 digits stays inside a signed 64-bit integer.
MAX_DIGITS = 18
_DIGITS = re.compile(r"[0-9]{1,%d}" % MAX_DIGITS)


def parse_count(value, what="count"):
    """Return value as an int >= 0, or raise ValueError.

    Accepted: an int (not a bool) in [0, 10**MAX_DIGITS), or a str that fully matches
    ASCII digits only. Rejected: bool, None, float, list/dict, "", signs, whitespace
    (including a trailing newline), non-ASCII digits, decimals, anything over the cap.
    """
    if isinstance(value, bool):
        raise ValueError(f"{what}: bool is not a count")
    if isinstance(value, int):
        if 0 <= value < 10**MAX_DIGITS:
            return value
        raise ValueError(f"{what}: integer out of range")
    if isinstance(value, str):
        if _DIGITS.fullmatch(value):
            return int(value)
        raise ValueError(f"{what}: string is not 1-{MAX_DIGITS} ASCII digits")
    raise ValueError(f"{what}: unsupported type {type(value).__name__}")
