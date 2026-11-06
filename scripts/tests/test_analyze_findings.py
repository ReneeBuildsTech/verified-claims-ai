#!/usr/bin/env python3
"""Offline tests for the parsing helpers in scripts/analyze_findings.py (no AWS, no boto3).

Run: ~/.venvs/vca/bin/python -I scripts/tests/test_analyze_findings.py
"""
import gzip
import importlib.util
import json
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "analyze_findings", Path(__file__).resolve().parent.parent / "analyze_findings.py")
af = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(af)

JOB = "job-1"


def gz(*lines):
    return gzip.compress("\n".join(lines).encode())


class DetectionTypes(unittest.TestCase):
    def test_collects_types_across_categories_once(self):
        result = {"sensitiveData": [
            {"category": "FINANCIAL_INFORMATION", "detections": [
                {"type": "CREDIT_CARD_NUMBER", "count": 40}, {"type": "BANK_ACCOUNT_NUMBER", "count": 1}]},
            {"category": "PERSONAL_INFORMATION", "detections": [
                {"type": "CREDIT_CARD_NUMBER", "count": 2}]},
        ]}
        self.assertEqual(af.detection_types(result), {"CREDIT_CARD_NUMBER", "BANK_ACCOUNT_NUMBER"})

    def test_missing_null_or_empty_sensitive_data(self):
        for result in (None, {}, {"sensitiveData": None}, {"sensitiveData": []},
                       {"sensitiveData": [{"category": "X"}]},
                       {"sensitiveData": [{"detections": [{"count": 3}]}]}):
            self.assertEqual(af.detection_types(result), set())


ROUTING = af.CUSTOM_IDENTIFIER_NAMES["routing_number"]
COMMERCIAL = af.CUSTOM_IDENTIFIER_NAMES["health_id_commercial"]


class CustomDetectionNames(unittest.TestCase):
    def test_names_from_detections(self):
        result = {"customDataIdentifiers": {"totalCount": 5, "detections": [
            {"arn": "arn:1", "name": ROUTING, "count": 3},
            {"arn": "arn:2", "name": COMMERCIAL, "count": 2},
        ]}}
        self.assertEqual(af.custom_detection_names(result), {ROUTING, COMMERCIAL})

    def test_absent_null_or_empty_block(self):
        for result in (None, {}, {"customDataIdentifiers": None}, {"customDataIdentifiers": {}},
                       {"customDataIdentifiers": {"detections": None, "totalCount": 0}},
                       {"customDataIdentifiers": {"detections": [], "totalCount": 0}}):
            self.assertEqual(af.custom_detection_names(result), set())

    def test_zero_count_is_not_a_detection(self):
        result = {"customDataIdentifiers": {"detections": [{"name": ROUTING, "count": 0}]}}
        self.assertEqual(af.custom_detection_names(result), set())

    def test_unnamed_entry_is_never_dropped(self):
        result = {"customDataIdentifiers": {"detections": [{"arn": "arn:9", "count": 1}, {"count": 1}]}}
        self.assertEqual(af.custom_detection_names(result), {"arn:9", "custom:<unnamed>"})

    def test_all_names_merges_managed_and_custom(self):
        result = {
            "sensitiveData": [{"detections": [{"type": "CREDIT_CARD_NUMBER", "count": 1}]}],
            "customDataIdentifiers": {"detections": [{"name": ROUTING, "count": 1}]},
        }
        self.assertEqual(af.all_detection_names(result), {"CREDIT_CARD_NUMBER", ROUTING})

    def test_custom_only_result_from_a_jsonl_record(self):
        line = json.dumps({"classificationDetails": {"jobId": JOB, "result": {
            "status": {"code": "COMPLETE"}, "sensitiveData": [],
            "customDataIdentifiers": {"totalCount": 1, "detections": [{"name": COMMERCIAL, "count": 1}]}}}})
        (rec,) = list(af.parse_jsonl_gz(gz(line)))
        found, result = af.dig(rec, "classificationDetails.result")
        self.assertTrue(found)
        self.assertEqual(af.all_detection_names(result), {COMMERCIAL})


def cdi(total, *counts, name=ROUTING):
    return {"customDataIdentifiers": {"totalCount": total,
                                      "detections": [{"arn": "arn:1", "name": name, "count": c} for c in counts]}}


class RealTypes(unittest.TestCase):
    """Discovery-result files carry counts as digit strings; GetFindings as ints."""

    def test_string_and_int_counts_give_identical_names(self):
        for total, count in (("3", "3"), (3, 3), ("3", 3), (3, "3")):
            with self.subTest(total=total, count=count):
                self.assertEqual(af.custom_detection_names(cdi(total, count)), {ROUTING})

    def test_zero_rule_applies_after_parsing(self):
        for total, count in (("0", "0"), (0, 0), ("0", 0), (0, "0"), ("0", "000")):
            with self.subTest(total=total, count=count):
                self.assertEqual(af.custom_detection_names(cdi(total, count)), set())

    def test_mixed_zero_and_nonzero_detections(self):
        result = cdi("1", "0")
        result["customDataIdentifiers"]["detections"].append({"name": COMMERCIAL, "count": "1"})
        self.assertEqual(af.custom_detection_names(result), {COMMERCIAL})

    def test_entry_without_count_is_still_counted(self):
        result = {"customDataIdentifiers": {"detections": [{"name": ROUTING}]}}
        self.assertEqual(af.custom_detection_names(result), {ROUTING})

    BAD = {"empty": "", "negative": "-1", "leading space": " 5", "decimal": "5.0",
           "unicode digit": "\u0663", "true": True, "null": None, "list": ["5"]}

    def test_bad_custom_counts_raise(self):
        for name, bad in self.BAD.items():
            with self.subTest(case=name, field="count"):
                with self.assertRaises(ValueError):
                    af.custom_detection_names(cdi("1", bad))
            with self.subTest(case=name, field="totalCount"):
                with self.assertRaises(ValueError):
                    af.custom_detection_names(cdi(bad, "1"))

    def test_bad_managed_count_raises_and_good_string_passes(self):
        good = {"sensitiveData": [{"detections": [{"type": "CREDIT_CARD_NUMBER", "count": "163"}]}]}
        self.assertEqual(af.detection_types(good), {"CREDIT_CARD_NUMBER"})
        for name, bad in self.BAD.items():
            with self.subTest(case=name):
                result = {"sensitiveData": [{"detections": [{"type": "T", "count": bad}]}]}
                with self.assertRaises(ValueError):
                    af.detection_types(result)

    def test_names_for_adds_the_object_key_but_not_the_value(self):
        with self.assertRaises(ValueError) as cm:
            af.names_for("CLM-1.json", cdi("1", "77x"))
        self.assertIn("CLM-1.json", str(cm.exception))
        self.assertNotIn("77x", str(cm.exception))

    def test_same_parser_as_the_lambda(self):
        # One implementation for both: the analyzer loads the Lambda's module file.
        self.assertTrue(af.macie_counts.__file__.endswith("stacks/ai/lambda/macie_counts.py"))


class JsonlGz(unittest.TestCase):
    def test_skips_blank_lines(self):
        self.assertEqual(list(af.parse_jsonl_gz(gz('{"a":1}', "", '{"b":2}', ""))), [{"a": 1}, {"b": 2}])

    def test_malformed_line_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            list(af.parse_jsonl_gz(gz('{"a":1}', "{not json")))

    def test_non_object_line_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "not an object"):
            list(af.parse_jsonl_gz(gz("[1,2]")))


class RecordOrigin(unittest.TestCase):
    def rec(self, job=None, origin=None):
        cd = {}
        if job is not None:
            cd["jobId"] = job
        if origin is not None:
            cd["originType"] = origin
        return {"classificationDetails": cd}

    def test_classification(self):
        self.assertEqual(af.record_origin(self.rec(JOB, "SENSITIVE_DATA_DISCOVERY_JOB"), JOB), "this-job")
        self.assertEqual(af.record_origin(self.rec("other"), JOB), "other-job")
        self.assertEqual(af.record_origin(self.rec(origin="AUTOMATED_SENSITIVE_DATA_DISCOVERY"), JOB),
                         "automated-discovery")
        self.assertEqual(af.record_origin({}, JOB), "automated-discovery")
        self.assertEqual(af.record_origin(self.rec(origin="SENSITIVE_DATA_DISCOVERY_JOB"), JOB), "unknown")


class Dig(unittest.TestCase):
    def test_distinguishes_absent_from_empty(self):
        rec = {"a": {"b": []}, "c": None}
        self.assertEqual(af.dig(rec, "a.b"), (True, []))
        self.assertEqual(af.dig(rec, "c"), (True, None))
        self.assertEqual(af.dig(rec, "a.x"), (False, None))
        self.assertEqual(af.dig(rec, "c.d"), (False, None))


class Reconcile(unittest.TestCase):
    MANIFEST = {
        "CLM-1": {"card_number", "routing_number"},
        "CLM-2": {"bank_account"},
        "CLM-3": set(),
        "CLM-4": set(),
        "CLM-5": {"card_number"},
    }
    TYPES = ["card_number", "bank_account", "routing_number"]

    def test_missed_false_positives_and_extras(self):
        per_object = {
            "CLM-1.json": {"CREDIT_CARD_NUMBER"},                         # routing missed
            "CLM-2.json": {"BANK_ACCOUNT_NUMBER", "CREDIT_CARD_NUMBER"},  # card not planted
            "CLM-3.json": {"BANK_ACCOUNT_NUMBER"},                        # clean but flagged
            "CLM-4.json": set(),                                          # clean, not flagged
            "CLM-9.json": {"SOMETHING_ELSE"},                             # not in manifest, unmapped
        }
        r = af.reconcile(self.MANIFEST, per_object, self.TYPES)
        self.assertEqual(r["types"]["card_number"]["planted"], 2)
        self.assertEqual(r["types"]["card_number"]["flagged"], 1)
        self.assertEqual(r["types"]["card_number"]["missed"], ["CLM-5"])
        self.assertEqual(r["types"]["card_number"]["detected_not_planted"], ["CLM-2"])
        self.assertEqual(r["types"]["bank_account"]["missed"], [])
        self.assertEqual(r["types"]["bank_account"]["detected_not_planted"], ["CLM-3"])
        self.assertEqual(r["types"]["routing_number"]["missed"], ["CLM-1"])
        self.assertEqual(r["clean_flagged"], ["CLM-3"])
        self.assertEqual(r["unknown_keys"], ["CLM-9"])
        self.assertEqual(r["unmapped_only"], {"CLM-9": ["SOMETHING_ELSE"]})

    def test_custom_names_map_to_routing_and_commercial(self):
        manifest = {"CLM-1": {"routing_number", "health_id_commercial"},
                    "CLM-2": {"routing_number"},
                    "CLM-3": {"card_number"},
                    "CLM-4": set()}
        per_object = {
            "CLM-1.json": {ROUTING, COMMERCIAL},           # both found
            "CLM-2.json": {"CREDIT_CARD_NUMBER"},          # routing missed; card not planted
            "CLM-3.json": {"CREDIT_CARD_NUMBER", COMMERCIAL},  # commercial not planted here
            "CLM-4.json": {ROUTING},                       # clean but flagged
        }
        types = ["card_number", "routing_number", "health_id_commercial"]
        r = af.reconcile(manifest, per_object, types)
        self.assertEqual(r["types"]["routing_number"]["flagged"], 1)
        self.assertEqual(r["types"]["routing_number"]["missed"], ["CLM-2"])
        self.assertEqual(r["types"]["routing_number"]["detected_not_planted"], ["CLM-4"])
        self.assertEqual(r["types"]["health_id_commercial"]["flagged"], 1)
        self.assertEqual(r["types"]["health_id_commercial"]["missed"], [])
        self.assertEqual(r["types"]["health_id_commercial"]["detected_not_planted"], ["CLM-3"])
        self.assertEqual(r["clean_flagged"], ["CLM-4"])
        self.assertEqual(r["unmapped_only"], {})

    def test_claim_id_strips_prefix_and_extension(self):
        self.assertEqual(af.claim_id("CLM-2025-000001.json"), "CLM-2025-000001")
        self.assertEqual(af.claim_id("dir/CLM-2025-000001.json"), "CLM-2025-000001")
        self.assertEqual(af.claim_id("noext"), "noext")


if __name__ == "__main__":
    unittest.main()
