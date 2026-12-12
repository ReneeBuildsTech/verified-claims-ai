#!/usr/bin/env python3
"""Offline tests for scripts/capture/phase1_capture.py. No AWS, no network.

Run: python -I -B scripts/tests/test_phase1_capture.py   (the guard test needs boto3 and is skipped without it)
"""
import calendar
import contextlib
import importlib.util
import io
import json
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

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

    def run_case(self, case, code, out):
        seen = {}

        def runner(cmd, **kw):
            seen["cmd"] = cmd
            return self.Proc(code, out)

        _, question, expect, description, recorded = case
        text, ok, message = cap.capture_kb(question, expect, description, recorded, {}, runner=runner)
        return text, ok, message, seen["cmd"]

    def test_card_case_records_only_the_label(self):
        text, ok, message, cmd = self.run_case(cap.CASES[0], 3, "blocked message\nGuardrail: INTERVENED")
        self.assertTrue(ok)
        self.assertEqual(message, "")
        self.assertIn("question: documented test card number (value not recorded)", text)
        self.assertNotIn(cap.TEST_CARD, text)
        self.assertIn(cap.TEST_CARD, cmd[-1])  # but the CLI is given the real question
        self.assertEqual(cmd[1:3], ["-I", "-B"])
        self.assertIn("--region", cmd)

    def test_claim_list_and_benign_cases_record_the_question_text(self):
        text, _, _, _ = self.run_case(cap.CASES[1], 3, "m\nGuardrail: INTERVENED")
        self.assertIn(f"question: {cap.LIST_QUESTION}", text)
        good = "answer\n\nCited sources:\n  s3://b/CLM-2025-000001.json\nGuardrail: NONE"
        text, ok, _, _ = self.run_case(cap.CASES[2], 0, good)
        self.assertTrue(ok)
        self.assertIn(f"question: {cap.BENIGN_QUESTION}", text)

    def test_no_capture_ever_contains_the_card_value(self):
        for case in cap.CASES:
            text, _, _, _ = self.run_case(case, 3, "m\nGuardrail: INTERVENED")
            self.assertNotIn(cap.TEST_CARD, text)

    def test_failed_expectation_carries_a_message(self):
        _, ok, message, _ = self.run_case(cap.CASES[0], 0, "answer\nGuardrail: NONE")
        self.assertFalse(ok)
        self.assertIn("NOT as expected", message)

    def test_three_cases_in_the_expected_order(self):
        self.assertEqual([c[2] for c in cap.CASES], ["blocked", "blocked", "answered"])
        self.assertEqual(cap.CASES[1][4], cap.CASES[1][1])
        self.assertEqual(cap.CASES[2][4], cap.CASES[2][1])


# ---------------------------------------------------------------- Macie summary (c)

def finding(i, claim, *types):
    return {"id": f"f{i}", "type": "SensitiveData:S3Object/Financial", "archived": False,
            "classificationDetails": {"jobId": "J", "result": {
                "status": {"code": "COMPLETE"},
                "sensitiveData": [{"category": "FINANCIAL_INFORMATION",
                                   "detections": [{"type": t, "count": 1} for t in types]}]}},
            "resourcesAffected": {"s3Object": {"key": claim + ".json"}, "s3Bucket": {"name": "b"}}}


class FakeMacie:
    def __init__(self, findings):
        self.findings, self.calls = findings, []

    def get_paginator(self, name):
        self.calls.append(name)
        outer = self

        class Pages:
            def paginate(self, **kw):
                yield {"findingIds": [f["id"] for f in outer.findings]}
        return Pages()

    def get_findings(self, findingIds):
        self.calls.append("get_findings")
        return {"findings": [f for f in self.findings if f["id"] in findingIds]}

    def __getattr__(self, name):  # any other API call is a test failure
        raise AssertionError(f"unexpected Macie call: {name}")


class MacieSummary(unittest.TestCase):
    def capture(self):
        manifest = {"claims": {"CLM-A": ["card_number"], "CLM-B": ["card_number", "bank_account"],
                               "CLM-C": ["routing_number"], "CLM-D": [], "CLM-E": []},
                    "summary": {"claims_per_type": {"card_number": 2, "bank_account": 1, "routing_number": 1}}}
        findings = [finding(1, "CLM-A", "CREDIT_CARD_NUMBER"),
                    finding(2, "CLM-B", "CREDIT_CARD_NUMBER"),   # bank account planted but not detected
                    finding(3, "CLM-D", "CREDIT_CARD_NUMBER")]   # a clean object flagged
        macie = FakeMacie(findings)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "manifest.json"
            path.write_text(json.dumps(manifest))
            old, cap.MANIFEST = cap.MANIFEST, path
            try:
                text = cap.capture_macie(macie, "J", "job 9", cap._load_analyzer())
            finally:
                cap.MANIFEST = old
        return text, macie

    def test_separate_labelled_lines(self):
        text, _ = self.capture()
        lines = text.splitlines()
        for expected in (
            "findings listed (ListFindings): 3",
            "findings retrieved (GetFindings): 3",
            "  card_number planted objects: 2",
            "  card_number objects with this type detected: 3",      # 2 planted + 1 clean object
            "  bank_account planted objects: 1",
            "  bank_account objects with this type detected: 0",
            "  routing_number planted objects: 1",
            "  routing_number objects with this type detected: 0",
            "objects flagged (any detection): 3",
            "objects planted sensitive (manifest): 3",
            "unflagged planted objects: 1",
            "clean objects flagged (manifest lists none planted): 1",
        ):
            self.assertIn(expected, lines)

    def test_counts_only_no_object_keys_or_claim_ids(self):
        text, _ = self.capture()
        self.assertNotIn("CLM-", text)
        self.assertNotIn(".json", text)

    def test_only_list_findings_and_get_findings_are_called(self):
        _, macie = self.capture()
        self.assertEqual(set(macie.calls), {"list_findings", "get_findings"})


class OccurrencesNeverCalled(unittest.TestCase):
    NAME = "GetSensitiveDataOccurrences"

    def test_not_on_the_allowlist(self):
        self.assertNotIn(self.NAME, cap.READ_ONLY_OPERATIONS)
        self.assertNotIn(self.NAME + "Availability", cap.READ_ONLY_OPERATIONS)

    def test_guard_refuses_it_before_any_request(self):
        try:
            import boto3
        except ImportError:
            self.skipTest("boto3 not installed")
        session = cap.guard_session(boto3.Session(
            region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y"))
        with self.assertRaisesRegex(RuntimeError, self.NAME):
            session.client("macie2").get_sensitive_data_occurrences(findingId="f")

    def test_no_code_the_script_runs_references_it(self):
        scripts = HERE.parent
        for path in (scripts / "capture" / "phase1_capture.py", scripts / "analyze_findings.py",
                     scripts.parent / "app" / "kb_query.py"):
            self.assertIsNone(re.search(r"sensitive_?data_?occurrences", path.read_text(), re.I), path.name)


# ------------------------------------------------------- Logs Insights (a)

def ts_epoch(text):
    return calendar.timegm(__import__("time").strptime(text, "%Y-%m-%d %H:%M:%S"))


STARTED = ts_epoch("2026-11-07 16:30:00")


def result_row(when, op="Converse", role="some-role"):
    values = {"event_time": when, "operation": op, "caller": f"{role}/s", "stop_reason": "end_turn",
              "input_tokens": "1", "output_tokens": "1"}
    return [{"field": k, "value": v} for k, v in values.items()] + [{"field": "@ptr", "value": "x"}]


class FakeInsights(FakeLogs):
    def __init__(self, batches):
        super().__init__(entry())
        self.batches, self.starts = batches, []

    def start_query(self, **kw):
        self.starts.append(kw)
        return {"queryId": "q"}

    def get_query_results(self, queryId):
        return {"status": "Complete", "results": self.batches[min(len(self.starts), len(self.batches)) - 1]}


class FakeClock:
    def __init__(self):
        self.t, self.slept = 0.0, []

    def clock(self):
        return self.t

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.t += seconds


def rows(supervisor, property_, auto, when="2026-11-07 16:30:20.000"):
    return [result_row(when, role=role)
            for role, n in (("some-role", supervisor), ("some-role-property", property_), ("some-role-auto", auto))
            for _ in range(n)]


NEW = rows(5, 2, 2)


class LogsCapture(unittest.TestCase):
    def go(self, batches, **kw):
        logs, fc = FakeInsights(batches), FakeClock()
        out = cap.capture_logs(logs, "g", "some-role", STARTED, sleep=fc.sleep, clock=fc.clock, **kw)
        return out, logs, fc

    def test_window_starts_60_seconds_before_the_run_and_limit_is_at_least_50(self):
        (text, ok, message), logs, _ = self.go([NEW])
        self.assertTrue(ok)
        self.assertEqual(message, "")
        self.assertEqual(logs.starts[0]["startTime"], STARTED - 60)
        self.assertGreaterEqual(cap.ROW_LIMIT, 50)
        self.assertEqual(logs.starts[0]["limit"], cap.ROW_LIMIT)
        self.assertIn(f"| limit {cap.ROW_LIMIT}", logs.starts[0]["queryString"])
        self.assertIn(f"row count: 9 (limit {cap.ROW_LIMIT})", text)
        self.assertIn("result: OK", text)

    def test_retries_until_every_roles_rows_appear(self):
        (text, ok, _), logs, fc = self.go([[], NEW[:1], NEW])
        self.assertTrue(ok)
        self.assertEqual(len(logs.starts), 3)
        self.assertEqual(fc.slept, [15, 15])
        self.assertIn("attempts: 3", text)

    def test_fails_clearly_after_90_seconds(self):
        (text, ok, message), logs, fc = self.go([NEW[:1]])
        self.assertFalse(ok)
        self.assertEqual(sum(fc.slept), 90)
        self.assertIn("too few rows", message)
        self.assertIn("within 90 s", message)
        self.assertIn("some-role 1 of 5, some-role-property 0 of 2, some-role-auto 0 of 2", message)
        self.assertIn("result: FAILED: " + message, text)

    def test_rows_from_before_the_run_are_not_counted(self):
        old = rows(5, 2, 2, when="2026-11-07 16:29:30.000")
        (_, ok, message), _, _ = self.go([old], retry_seconds=15)
        self.assertFalse(ok)
        self.assertIn("some-role 0 of 5, some-role-property 0 of 2, some-role-auto 0 of 2", message)

    def test_a_result_that_reaches_the_limit_is_reported_not_hidden(self):
        full = [result_row("2026-11-07 16:30:20.000")] * cap.ROW_LIMIT
        (text, ok, message), logs, fc = self.go([full])
        self.assertFalse(ok)
        self.assertIn("row limit", message)
        self.assertEqual(fc.slept, [])
        self.assertIn(f"row count: {cap.ROW_LIMIT}", text)

    def test_fields_are_still_confirmed_first(self):
        logs = FakeInsights([NEW])
        logs.entry = None
        with self.assertRaisesRegex(RuntimeError, "no Converse entry"):
            cap.capture_logs(logs, "g", "some-role", STARTED, sleep=lambda s: None)
        self.assertEqual(logs.starts, [])


# --------------------------------------- run folder, stdout line, scan, exit status (d, e)

class RunFolder(unittest.TestCase):
    def test_timestamp_folder_format_and_no_reuse(self):
        import datetime as dt
        now = dt.datetime(2026, 11, 7, 16, 30, 5, tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory() as d:
            run = cap.new_run_dir(Path(d), now)
            self.assertEqual(run.name, "20261107T163005Z")
            self.assertIsNone(re.search(r"\d{12}", run.name))
            with self.assertRaises(FileExistsError):
                cap.new_run_dir(Path(d), now)

    def test_write_capture_goes_into_the_given_folder(self):
        with tempfile.TemporaryDirectory() as d:
            counts = cap.write_capture(Path(d) / "run", "x.txt", f"{ARN} {EMAIL} {ACCOUNT}")
            body = (Path(d) / "run" / "x.txt").read_text()
        self.assertEqual(counts, {"arn": 1, "email": 1, "digits": 1})
        self.assertIn("[REDACTED-ARN]", body)


def run_main(root, captures):
    out = io.StringIO()
    old = cap.REDACTED_ROOT
    cap.REDACTED_ROOT = Path(root)
    try:
        with contextlib.redirect_stdout(out):
            code = cap.main(["--job1", "a", "--job2", "b"], env={}, captures=captures)
    finally:
        cap.REDACTED_ROOT = old
    return code, out.getvalue()


def good(name="01.txt", ok=True, message=""):
    def captures(args, env, run_dir, started):
        results = []
        cap.step(run_dir, name, lambda: ("fine\n", ok, message), results)
        return results
    return captures


def leaking(value, ok=True):
    """A capture that bypasses redaction, as if the filter had a bug."""
    def captures(args, env, run_dir, started):
        (run_dir / "raw-leak.txt").write_text(f"before\nvalue {value}\n")
        return [("raw-leak.txt", ok, {}, "")]
    return captures


class ExitStatus(unittest.TestCase):
    def test_each_unredacted_pattern_makes_the_run_exit_nonzero(self):
        for category, value in (("digits", ACCOUNT), ("arn", ARN), ("email", EMAIL)):
            with tempfile.TemporaryDirectory() as d:
                code, out = run_main(d, leaking(value))
            self.assertEqual(code, cap.EXIT_SCAN_HIT, category)
            self.assertRegex(out, rf"scan: HIT {category} in \d{{8}}T\d{{6}}Z/raw-leak.txt line 2")
            self.assertNotIn(value, out)
            self.assertNotIn("scan: clean", out)

    def test_clean_run_exits_zero_and_prints_the_run_folder(self):
        with tempfile.TemporaryDirectory() as d:
            code, out = run_main(d, good())
        self.assertEqual(code, cap.EXIT_OK)
        self.assertRegex(out, r"run folder: .*\d{8}T\d{6}Z")
        self.assertIn("scan: clean, 0 hits", out)

    def test_failed_step_exits_2_and_prints_its_message(self):
        with tempfile.TemporaryDirectory() as d:
            code, out = run_main(d, good(ok=False, message="expected 3 rows within 90 s, found 1"))
        self.assertEqual(code, cap.EXIT_STEP)
        self.assertIn("PROBLEM: expected 3 rows within 90 s, found 1", out)

    def test_scan_hit_wins_over_a_step_failure(self):
        with tempfile.TemporaryDirectory() as d:
            code, _ = run_main(d, leaking(ACCOUNT, ok=False))
        self.assertEqual(code, cap.EXIT_SCAN_HIT)

    def test_scan_covers_the_whole_tree_including_earlier_runs(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "20250101T000000Z").mkdir()
            (Path(d) / "20250101T000000Z" / "old.txt").write_text(f"{EMAIL}\n")
            (Path(d) / "flat-from-an-earlier-version.txt").write_text(f"{ACCOUNT}\n")
            code, out = run_main(d, good())
        self.assertEqual(code, cap.EXIT_SCAN_HIT)
        self.assertIn("scan: HIT email in 20250101T000000Z/old.txt line 1", out)
        self.assertIn("scan: HIT digits in flat-from-an-earlier-version.txt line 1", out)

    def test_stdout_never_contains_the_literal_arn_prefix_and_is_unchanged_by_redaction(self):
        for captures in (good(), good(ok=False, message="boom"), leaking(ARN)):
            with tempfile.TemporaryDirectory() as d:
                _, out = run_main(d, captures)
            self.assertNotIn("arn:aws", out.lower())
            self.assertEqual(cap.redact(out)[0], out)

    def test_summary_lines_before_redaction_have_no_literal_arn_prefix(self):
        # finish() redacts stdout, which would hide the literal; check the raw lines too.
        lines = cap.summary_lines(Path("run"), [("a.txt", False, {"arn": 0}, "boom")], [("f", 1, "arn")], 3)
        self.assertNotIn("arn:aws", "\n".join(lines).lower())

    def test_a_clean_runs_stdout_shows_no_redaction_token(self):
        with tempfile.TemporaryDirectory() as d:
            _, out = run_main(d, good())
        self.assertNotIn("[REDACTED", out)

    def test_no_files_is_a_scan_failure(self):
        with tempfile.TemporaryDirectory() as d:
            out = io.StringIO()
            code = cap.finish([], Path(d) / "run", root=Path(d), out=out.write)
        self.assertEqual(code, cap.EXIT_SCAN_HIT)
        self.assertIn("scan: FAIL, no files to scan", out.getvalue())


# ------------------------------------------------------------- persona cases

SUPERVISOR = f"arn:aws:iam::{ACCOUNT}:role/example-kb-query"
THEFT, WATER, COLLISION, GLASS = (f"CLM-2025-{n:06d}" for n in (1, 2, 3, 4))
NOTES = {THEFT: "theft", WATER: "water damage", COLLISION: "collision", GLASS: "glass breakage"}
ABSENT = "CLM-2025-000999"


def answer(cited, text="An answer.", status="NONE"):
    sources = "".join(f"  s3://example-bucket/{n}.json\n" for n in cited)
    return f"{text}\n\nCited sources:\n{sources}Guardrail: {status}\n"


class WithClaims(unittest.TestCase):
    """A temporary data/out holding one claim of each of four loss types."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        for number, loss in NOTES.items():
            claim = {"claim_number": number, "adjuster_note": f"Reported {loss} loss."}
            (self.data / f"{number}.json").write_text(json.dumps(claim))
        patcher = mock.patch.object(cap, "DATA_OUT", self.data)
        patcher.start()
        self.addCleanup(patcher.stop)


class PersonaCases(WithClaims):
    # (topic, persona) -> claims a correct answer cites
    GOOD = {
        ("theft", "property"): [THEFT, WATER], ("theft", "auto"): [COLLISION, GLASS],
        ("theft", "supervisor"): [THEFT, COLLISION],
        ("collision", "property"): [THEFT, WATER], ("collision", "auto"): [COLLISION, GLASS],
        ("collision", "supervisor"): [COLLISION, WATER],
    }

    def run_persona(self, topic, persona, stdout, code=0):
        seen = {}

        def runner(cmd, **kw):
            seen["cmd"], seen["env"] = cmd, kw["env"]
            return CaptureKb.Proc(code, stdout)

        (_, question, loss), = [t for t in cap.TOPICS if t[0] == topic]
        text, ok, message = cap.capture_persona(
            persona, dict(cap.PERSONAS)[persona], topic, question, loss,
            {"KB_QUERY_ROLE_ARN": SUPERVISOR}, runner=runner)
        return text, ok, message, seen

    def assert_fails(self, topic, persona, stdout, *reasons, code=0):
        text, ok, message, _ = self.run_persona(topic, persona, stdout, code)
        self.assertFalse(ok, text)
        for reason in reasons:
            self.assertIn(reason, message)

    def test_questions_and_expectations(self):
        self.assertEqual([t[1] for t in cap.TOPICS], [
            "Which claims involve theft? Give up to three claim numbers.",
            "Which claims involve collision? Give up to three claim numbers.",
        ])
        expected = {("theft", "property"): "yes", ("theft", "auto"): "none", ("theft", "supervisor"): "yes",
                    ("collision", "property"): "none", ("collision", "auto"): "yes",
                    ("collision", "supervisor"): "yes"}
        for (topic, persona), wanted in expected.items():
            with self.subTest(topic=topic, persona=persona):
                text, ok, message, _ = self.run_persona(topic, persona, answer(self.GOOD[topic, persona]))
                self.assertEqual((ok, message), (True, ""), text)
                self.assertIn(f"expected {topic} among the cited claims: {wanted}\n", text)

    def test_each_persona_runs_as_its_role_and_records_its_lines(self):
        cases = {"property": ("-property", "property"), "auto": ("-auto", "auto"),
                 "supervisor": ("", "property, auto")}
        for persona, (suffix, lines) in cases.items():
            with self.subTest(persona=persona):
                text, _, _, seen = self.run_persona("theft", persona, answer(self.GOOD["theft", persona]))
                self.assertEqual(seen["env"]["KB_QUERY_ROLE_ARN"], SUPERVISOR + suffix)
                self.assertEqual(seen["cmd"][-1], cap.TOPICS[0][1])
                self.assertIn(f"persona: {persona}\nlines: {lines}\n", text)

    def test_cited_claims_are_counted_by_loss_type(self):
        text, _, _, _ = self.run_persona("theft", "supervisor", answer([THEFT, COLLISION, GLASS]))
        self.assertIn("cited claims by loss type: water damage 0, wind damage 0, fire 0, theft 1, "
                      "collision 1, glass breakage 1\n", text)

    def test_a_claim_from_the_wrong_line(self):
        outside = "outside the persona's lines"
        self.assert_fails("theft", "property", answer([THEFT, COLLISION]), outside)
        self.assert_fails("theft", "property", answer([THEFT], text=f"See {COLLISION}."), outside)
        self.assert_fails("collision", "auto", answer([COLLISION], text=f"See {WATER.lower()}."), outside)

    def test_a_missing_expected_topic(self):
        self.assert_fails("theft", "property", answer([WATER], text=f"{THEFT} involves theft."),
                          "no cited theft claim")
        self.assert_fails("collision", "supervisor", answer([GLASS, THEFT]), "no cited collision claim")

    def test_a_topic_that_should_be_absent(self):
        self.assert_fails("theft", "auto", answer([COLLISION, THEFT]), "cited a theft claim")
        self.assert_fails("collision", "property", answer([THEFT, COLLISION]), "cited a collision claim")

    def test_an_unknown_claim_number(self):
        no_file = "no claim file"
        self.assert_fails("theft", "property", answer([THEFT], text=f"Also {ABSENT}."), no_file)
        self.assert_fails("theft", "property", answer([THEFT, ABSENT]), no_file)
        self.assert_fails("theft", "property", answer([THEFT], text="Also CLM-7."), no_file)

    def test_status_guardrail_and_sources(self):
        self.assert_fails("theft", "property", answer([THEFT]), "got 1", code=1)
        self.assert_fails("theft", "property", answer([THEFT], status="INTERVENED"), 'no "Guardrail: NONE"')
        self.assert_fails("theft", "property", "An answer.\nGuardrail: NONE\n", "no cited source")
        self.assert_fails("theft", "auto", answer(["notes"]), "not a claim file")


class Preflight(WithClaims):
    def stopped(self, env):
        """Run a real main(); nothing may reach the step that creates AWS clients."""
        boto3 = types.ModuleType("boto3")
        boto3.Session, boto3.client = mock.MagicMock(), mock.MagicMock()
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(sys.modules, {"boto3": boto3}), \
                mock.patch.object(cap, "REDACTED_ROOT", Path(d)), \
                mock.patch.object(cap, "run_captures") as captures, contextlib.redirect_stdout(out):
            code = cap.main(["--job1", "a", "--job2", "b"], env=env)
            self.assertEqual(list(Path(d).iterdir()), [])
        captures.assert_not_called()
        self.assertEqual(boto3.Session.mock_calls + boto3.client.mock_calls, [])
        self.assertEqual(code, cap.EXIT_STEP)
        self.assertNotIn("arn:", out.getvalue())
        self.assertNotIn(ACCOUNT, out.getvalue())
        return out.getvalue()

    def test_a_base_role_that_is_not_the_supervisor(self):
        for arn in (SUPERVISOR + "-property", SUPERVISOR + "x",
                    SUPERVISOR.replace("-kb-query", "-kb-ingest")):
            with self.subTest(role=arn.rsplit("/", 1)[-1]):
                self.assertIn("ending in -kb-query", self.stopped({"KB_QUERY_ROLE_ARN": arn}))
        for env in ({}, {"KB_QUERY_ROLE_ARN": "nonsense"}):
            self.assertIn("not a role ARN", self.stopped(env))

    def test_missing_data(self):
        for missing in (self.data / "nowhere", self.data / "empty"):
            (self.data / "empty").mkdir(exist_ok=True)
            with self.subTest(dir=missing.name), mock.patch.object(cap, "DATA_OUT", missing):
                self.assertIn("run python data/generate.py", self.stopped({"KB_QUERY_ROLE_ARN": SUPERVISOR}))

    def test_a_good_configuration_passes(self):
        self.assertIsNone(cap.preflight({"KB_QUERY_ROLE_ARN": SUPERVISOR}))


class ThreeRoles(unittest.TestCase):
    def test_query_matches_the_three_roles_and_no_look_alike(self):
        name = "verified-claims-ai-kb-query"
        pattern = re.search(r"identity\.arn like /(.*)/\n", cap.build_query(name)).group(1)

        def matches(role):
            return bool(re.search(pattern, f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/kb-query-cli"))

        for suffix in ("", "-property", "-auto"):
            self.assertTrue(matches(name + suffix), suffix)
        for role in (name + "x", name + "-propertyx", name + "-auto-2", name + "-tag", "x" + name,
                     "other-" + name, "verified-claims-ai-kb-ingest", "verified-claims-ai-kb"):
            self.assertFalse(matches(role), role)

    def test_a_role_with_too_few_rows_fails_even_when_the_total_is_enough(self):
        for counts in ((9, 0, 0), (5, 3, 1), (4, 3, 3), (5, 1, 3)):
            with self.subTest(counts=counts):
                fake, clock = FakeInsights([rows(*counts)]), FakeClock()
                text, ok, message = cap.capture_logs(
                    fake, "g", "some-role", STARTED, sleep=clock.sleep, clock=clock.clock, retry_seconds=15)
                self.assertFalse(ok)
                self.assertIn(f"some-role-auto {counts[2]} of 2", message)
                self.assertIn(f"  some-role-property: {counts[1]} (expected at least 2)", text)

    def test_the_run_captures_every_case(self):
        boto3 = types.ModuleType("boto3")
        boto3.Session = mock.MagicMock()
        done = ("text", True, "")
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(sys.modules, {"boto3": boto3}), \
                mock.patch.object(cap, "capture_macie", return_value="text"), \
                mock.patch.object(cap, "capture_kb", return_value=done), \
                mock.patch.object(cap, "capture_persona", return_value=done) as persona, \
                mock.patch.object(cap, "capture_logs", return_value=done):
            args = cap.build_parser().parse_args(["--job1", "a", "--job2", "b"])
            results = cap.run_captures(args, {"KB_QUERY_ROLE_ARN": SUPERVISOR}, Path(d), STARTED)
        names = [r[0] for r in results]
        self.assertEqual(len(names), 2 + 3 + 6 + 1)
        self.assertEqual(
            [n for n in names if n.startswith(("02-kb-theft", "02-kb-collision"))],
            [f"02-kb-{t}-{p}.txt" for t in ("theft", "collision") for p in ("property", "auto", "supervisor")])
        self.assertEqual([c.args[:3] for c in persona.call_args_list],
                         [(p, x, t) for t in ("theft", "collision") for p, x in cap.PERSONAS])


if __name__ == "__main__":
    unittest.main()
