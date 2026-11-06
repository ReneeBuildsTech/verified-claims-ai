"""Tests for macie_counts.parse_count. Run from this directory:

    python -m unittest -v test_macie_counts
"""
import unittest

from macie_counts import MAX_DIGITS, parse_count


class Accepts(unittest.TestCase):
    def test_ints_and_digit_strings_are_equivalent(self):
        for n in (0, 1, 5, 145, 10**17, 10**18 - 1):
            with self.subTest(n=n):
                self.assertEqual(parse_count(n), n)
                self.assertEqual(parse_count(str(n)), n)

    def test_zero_is_zero_either_way(self):
        self.assertEqual(parse_count(0), parse_count("0"))
        self.assertEqual(parse_count("0"), 0)

    def test_leading_zeros_and_max_length(self):
        self.assertEqual(parse_count("007"), 7)
        self.assertEqual(parse_count("9" * MAX_DIGITS), 10**MAX_DIGITS - 1)


class Rejects(unittest.TestCase):
    CASES = {
        "empty": "",
        "negative string": "-1",
        "plus sign": "+5",
        "leading space": " 5",
        "trailing space": "5 ",
        "trailing newline": "5\n",
        "decimal string": "5.0",
        "float": 5.0,
        "arabic-indic digit": "٣",
        "superscript digit": "²",
        "fullwidth digit": "５",
        "true": True,
        "false": False,
        "null": None,
        "list": [5],
        "dict": {"n": 5},
        "hex": "0x10",
        "exponent": "1e3",
        "negative int": -1,
        "int over cap": 10**MAX_DIGITS,
        "string over cap": "1" * (MAX_DIGITS + 1),
    }

    def test_rejected(self):
        for name, value in self.CASES.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    parse_count(value, "totalCount")

    def test_message_names_the_field_and_never_echoes_the_value(self):
        for value in ("12345x", " 98765", "-4242", "٣٤"):
            with self.assertRaises(ValueError) as cm:
                parse_count(value, "totalCount")
            self.assertIn("totalCount", str(cm.exception))
            self.assertNotIn(value.strip(), str(cm.exception))


if __name__ == "__main__":
    unittest.main()
