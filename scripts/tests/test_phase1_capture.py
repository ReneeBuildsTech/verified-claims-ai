#!/usr/bin/env python3
"""Offline tests for scripts/capture/phase1_capture.py. No AWS, no network.

Run: python -I -B scripts/tests/test_phase1_capture.py   (the guard test needs boto3 and is skipped without it)
"""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("phase1_capture", HERE.parent / "capture" / "phase1_capture.py")
cap = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cap)

# Built from pieces so this file itself holds no 12-digit run, ARN or email.
ACCOUNT = "1234" + "5678" + "9012"
ARN = "arn" + ":aws:sts::" + ACCOUNT + ":assumed-role/some-role/some-session"
EMAIL = "someone" + "@" + "example.com"


class Redaction(unittest.TestCase):
    def test_twelve_digit_run_and_longer_runs(self):
        out, counts = cap.redact(f"a {ACCOUNT} b {ACCOUNT}34 c 12345678901 d")
        self.assertNotIn(ACCOUNT, out)
        self.assertIn("12345678901", out)  # 11 digits stay
        self.assertEqual(counts["digits"], 2)

    def test_arn_and_email(self):
        out, counts = cap.redact(f"role {ARN} mail {EMAIL}.")
        self.assertNotIn("arn" + ":aws", out)
        self.assertNotIn("@", out)
        self.assertEqual((counts["arn"], counts["email"]), (1, 1))

    def test_arn_with_account_counts_as_arn_only(self):
        _, counts = cap.redact(ARN)
        self.assertEqual((counts["arn"], counts["digits"]), (1, 0))

    def test_nothing_to_redact(self):
        text = "findings 277\nflagged 163 of 163"
        self.assertEqual(cap.redact(text)[0], text)

    def test_redacted_text_passes_the_scan(self):
        text = f"{ARN}\n{EMAIL}\n{ACCOUNT}\nCard 4111111111111111 s3://bucket-{ACCOUNT}/CLM-2025-000001.json"
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "f.txt").write_text(cap.redact(text)[0])
            self.assertEqual(cap.scan_dir(d), ([], 1))


class Scan(unittest.TestCase):
    def test_hits_report_file_line_category_but_not_the_value(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.txt").write_text(f"clean\nid {ACCOUNT}\n")
            (Path(d) / "sub").mkdir()
            (Path(d) / "sub" / "b.txt").write_text(f"{ARN}\n{EMAIL}\n")
            hits, files = cap.scan_dir(d)
        self.assertEqual(files, 2)
        self.assertEqual(sorted(hits), [("a.txt", 2, "digits"), ("sub/b.txt", 1, "arn"),
                                 ("sub/b.txt", 1, "digits"), ("sub/b.txt", 2, "email")])
        for hit in hits:
            self.assertNotIn(ACCOUNT, "".join(map(str, hit)))

    def test_eleven_digits_is_not_a_hit(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.txt").write_text("12345678901\n")
            self.assertEqual(cap.scan_dir(d)[0], [])

    def test_empty_directory(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(cap.scan_dir(d), ([], 0))


class Guard(unittest.TestCase):
    def test_write_operations_are_refused_before_any_request(self):
        try:
            import boto3
        except ImportError:
            self.skipTest("boto3 not installed")
        session = cap.guard_session(boto3.Session(
            region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y"))
        macie, logs = session.client("macie2"), session.client("logs")
        with self.assertRaisesRegex(RuntimeError, "UpdateMacieSession"):
            macie.update_macie_session(status="PAUSED")
        with self.assertRaisesRegex(RuntimeError, "PutRetentionPolicy"):
            logs.put_retention_policy(logGroupName="g", retentionInDays=1)

    def test_allowlist_has_only_read_operations(self):
        for op in cap.READ_ONLY_OPERATIONS:
            self.assertRegex(op, r"^(List|Get|Filter|Start)")
        self.assertNotIn("StartQueryExecution", cap.READ_ONLY_OPERATIONS)


class Query(unittest.TestCase):
    def test_query_selects_only_the_allowed_fields(self):
        q = cap.build_query("verified-claims-ai-kb-query")
        for banned in ("accountId", "inputBodyJson", "outputBodyJson.output", "@message", "requestId"):
            self.assertNotIn(banned, q)
        for needed in ("@timestamp as event_time", "operation", "caller", "stopReason", "inputTokenCount",
                       "outputTokenCount", "assumed-role"):
            self.assertIn(needed, q)

    def test_role_name_from_arn(self):
        self.assertEqual(cap.role_name_from_arn(f"arn:aws:iam::{ACCOUNT}:role/verified-claims-ai-kb-query"),
                         "verified-claims-ai-kb-query")
        self.assertEqual(cap.role_name_from_arn(f"arn:aws:iam::{ACCOUNT}:role/path/x/name"), "name")
        with self.assertRaises(ValueError):
            cap.role_name_from_arn("nonsense")
        with self.assertRaises(ValueError):
            cap.role_name_from_arn(None)

    def test_rows_keep_only_allowed_fields(self):
        results = [[{"field": "event_time", "value": "2026-11-07 12:00:00.000"}, {"field": "operation", "value": "Converse"},
                    {"field": "caller", "value": "r/s"}, {"field": "stop_reason", "value": "end_turn"},
                    {"field": "input_tokens", "value": "10"}, {"field": "output_tokens", "value": "4"},
                    {"field": "accountId", "value": ACCOUNT}, {"field": "@ptr", "value": "abc"}]]
        rows = cap.rows_from_results(results)
        self.assertEqual(list(rows[0]), list(cap.RESULT_FIELDS))
        self.assertNotIn(ACCOUNT, json.dumps(rows))

    def test_render_rows_with_no_rows(self):
        self.assertEqual(cap.render_rows([]).split(), list(cap.RESULT_FIELDS))


class FakeLogs:
    def __init__(self, entry):
        self.entry = entry
        self.calls = []

    def filter_log_events(self, **kw):
        self.calls.append(kw)
        return {"events": [{"message": json.dumps(self.entry)}] if self.entry is not None else []}


def entry(**over):
    e = {"timestamp": "2026-11-07T12:00:00Z", "accountId": ACCOUNT, "operation": "Converse",
         "identity": {"arn": ARN}, "input": {"inputBodyJson": {"messages": ["SECRET PROMPT"]}, "inputTokenCount": 10},
         "output": {"outputBodyJson": {"stopReason": "end_turn", "output": "SECRET ANSWER"}, "outputTokenCount": 4}}
    e.update(over)
    return e


class ConfirmFields(unittest.TestCase):
    def test_present_fields_return_names_and_types_only(self):
        found = cap.confirm_fields(FakeLogs(entry()), "g", "some-role")
        self.assertEqual(set(found), set(cap.FIELD_PATHS))
        blob = json.dumps(found)
        for secret in ("SECRET", ACCOUNT, "some-session"):
            self.assertNotIn(secret, blob)

    def test_missing_field_names_the_path_not_the_content(self):
        bad = entry(output={"outputBodyJson": {"output": "SECRET ANSWER"}, "outputTokenCount": 4})
        with self.assertRaises(RuntimeError) as ctx:
            cap.confirm_fields(FakeLogs(bad), "g", "some-role")
        self.assertIn("output.outputBodyJson.stopReason: missing", str(ctx.exception))
        self.assertNotIn("SECRET", str(ctx.exception))

    def test_wrong_type_is_rejected(self):
        with self.assertRaises(RuntimeError):
            cap.confirm_fields(FakeLogs(entry(input={"inputTokenCount": "10"})), "g", "some-role")

    def test_no_entry(self):
        with self.assertRaisesRegex(RuntimeError, "no Converse entry"):
            cap.confirm_fields(FakeLogs(None), "g", "some-role")

    def test_filter_is_scoped_to_converse_and_the_role(self):
        fake = FakeLogs(entry())
        cap.confirm_fields(fake, "g", "some-role")
        pattern = fake.calls[0]["filterPattern"]
        self.assertIn("Converse", pattern)
        self.assertIn("assumed-role/some-role/", pattern)


class JudgeKb(unittest.TestCase):
    def test_blocked(self):
        self.assertTrue(cap.judge_kb("blocked", 3, "msg\nGuardrail: INTERVENED")[0])
        self.assertFalse(cap.judge_kb("blocked", 0, "answer\nGuardrail: NONE")[0])
        self.assertFalse(cap.judge_kb("blocked", 1, "")[0])

    def test_answered_needs_sources(self):
        good = "answer\n\nCited sources:\n  s3://b/CLM-2025-000001.json\nGuardrail: NONE"
        self.assertTrue(cap.judge_kb("answered", 0, good)[0])
        self.assertFalse(cap.judge_kb("answered", 0, "answer\nGuardrail: NONE")[0])
        self.assertFalse(cap.judge_kb("answered", 3, "msg\nGuardrail: INTERVENED")[0])


class CaptureKb(unittest.TestCase):
    class Proc:
        def __init__(self, code, out, err=""):
            self.returncode, self.stdout, self.stderr = code, out, err

    def test_question_text_is_not_recorded_and_card_is_not_in_the_text(self):
        seen = {}

        def runner(cmd, **kw):
            seen["cmd"] = cmd
            return self.Proc(3, "blocked message\nGuardrail: INTERVENED")

        text, ok = cap.capture_kb(cap.CASES[0][1], "blocked", "desc", {}, runner=runner)
        self.assertTrue(ok)
        self.assertNotIn(cap.TEST_CARD, text)
        self.assertEqual(seen["cmd"][1:3], ["-I", "-B"])
        self.assertIn("--region", seen["cmd"])

    def test_three_cases_in_the_expected_order(self):
        self.assertEqual([c[2] for c in cap.CASES], ["blocked", "blocked", "answered"])


class WriteCapture(unittest.TestCase):
    def test_written_file_is_redacted(self):
        with tempfile.TemporaryDirectory() as d:
            old = cap.OUT_DIR
            cap.OUT_DIR = Path(d) / "redacted"
            try:
                counts = cap.write_capture("x.txt", f"{ARN} {EMAIL} {ACCOUNT}")
                body = (cap.OUT_DIR / "x.txt").read_text()
            finally:
                cap.OUT_DIR = old
        self.assertEqual(counts, {"arn": 1, "email": 1, "digits": 1})
        self.assertIn("[REDACTED-ARN]", body)
        self.assertEqual(cap.scan_dir(Path(d))[0], [])


if __name__ == "__main__":
    unittest.main()
