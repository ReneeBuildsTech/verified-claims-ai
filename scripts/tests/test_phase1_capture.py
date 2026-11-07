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


def result_row(when, op="Converse"):
    values = {"event_time": when, "operation": op, "caller": "r/s", "stop_reason": "end_turn",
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


NEW = [result_row(f"2026-11-07 16:30:{s}.000") for s in (20, 21, 22)]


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
        self.assertIn(f"row count: 3 (limit {cap.ROW_LIMIT})", text)
        self.assertIn("result: OK", text)

    def test_retries_until_the_three_rows_appear(self):
        (text, ok, _), logs, fc = self.go([[], NEW[:1], NEW])
        self.assertTrue(ok)
        self.assertEqual(len(logs.starts), 3)
        self.assertEqual(fc.slept, [15, 15])
        self.assertIn("attempts: 3", text)

    def test_fails_clearly_after_90_seconds(self):
        (text, ok, message), logs, fc = self.go([NEW[:1]])
        self.assertFalse(ok)
        self.assertEqual(sum(fc.slept), 90)
        self.assertIn("expected 3 rows", message)
        self.assertIn("within 90 s", message)
        self.assertIn("found 1", message)
        self.assertIn("result: FAILED: " + message, text)

    def test_rows_from_before_the_run_are_not_counted(self):
        old = [result_row("2026-11-07 16:29:30.000")] * 3
        (_, ok, message), _, _ = self.go([old], retry_seconds=15)
        self.assertFalse(ok)
        self.assertIn("found 0", message)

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


if __name__ == "__main__":
    unittest.main()
