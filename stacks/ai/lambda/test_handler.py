"""Mocked tests for handler.py (no AWS calls). Run from this directory:

    python -m unittest -v test_handler        (needs boto3 importable)

These exercise the guard logic against *assumed* Macie record shapes. They do
not prove the real result/finding schema; that is validated against real output
before copy_enabled is turned on.
"""
import base64
import gzip
import json
import os
import unittest
from unittest import mock

os.environ.update(
    RAW_BUCKET="raw",
    CLEARED_BUCKET="clr",
    RESULTS_BUCKET="res",
    RESULTS_PREFIX="discovery-results/",
    MACIE_LOG_GROUP="/aws/macie/classificationjobs",
    ACCOUNT_ID="1",
    JOB_ID_PARAM="/p/job-id",
    JOB_ID_PLACEHOLDER="PLACEHOLDER-NOT-SET",
    AWS_DEFAULT_REGION="us-east-1",
)
import handler as h  # noqa: E402

RAW = [f"k{i}" for i in range(10)]
FLAG = {"k1", "k4"}
JOB = "J"
OK_LOG = ("JOB_CREATED", "ONE_TIME_JOB_STARTED", "BUCKET_MATCHED_THE_CRITERIA", "JOB_COMPLETED")


CDI_HIT = {"detections": [{"arn": "arn:x", "name": "routing", "count": 2}], "totalCount": 2}
CDI_EMPTY = {"detections": [], "totalCount": 0}


def rec(key, code="COMPLETE", job=JOB, drop=None, cdi="unset", managed=None):
    """cdi: "unset" omits customDataIdentifiers (as real records do when none ran).
    managed: True/False overrides the FLAG-based sensitiveData content."""
    r = {
        "classificationDetails": {
            "jobId": job,
            "result": {"status": {"code": code}, "sensitiveData": [{"category": "X"}] if key in FLAG else []},
        },
        "resourcesAffected": {"s3Bucket": {"name": "raw"}, "s3Object": {"key": key}},
    }
    if cdi != "unset":
        r["classificationDetails"]["result"]["customDataIdentifiers"] = cdi
    if managed is not None:
        r["classificationDetails"]["result"]["sensitiveData"] = [{"category": "X"}] if managed else []
    if drop == "status":
        del r["classificationDetails"]["result"]["status"]
    if drop == "key":
        del r["resourcesAffected"]["s3Object"]
    return r


def finding(key):
    return {"resourcesAffected": {"s3Bucket": {"name": "raw"}, "s3Object": {"key": key}}}


class Pager:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kw):
        return self.pages(kw) if callable(self.pages) else self.pages


class Env:
    """Builds mocked clients; `cleared` collects copied keys."""

    def __init__(self, param=JOB, job_status="COMPLETE", log_types=OK_LOG, records=None,
                 finding_ids=("k1", "k4"), findings=None):
        records = [rec(k) for k in RAW] if records is None else records
        findings = [finding(k) for k in finding_ids] if findings is None else findings
        self.cleared = set()
        h.macie, h.logs, h.s3, h.ssm = mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock()
        h.ssm.get_parameter.return_value = {"Parameter": {"Value": param}}
        h.macie.describe_classification_job.return_value = {"jobStatus": job_status}
        h.logs.filter_log_events.return_value = {
            "events": [{"message": json.dumps({"eventType": t, "jobId": JOB})} for t in log_types]
        }

        def s3_pages(kw):
            b = kw["Bucket"]
            if b == "raw":  # two pages: pagination must be followed
                return [{"Contents": [{"Key": k} for k in RAW[:5]]}, {"Contents": [{"Key": k} for k in RAW[5:]]}]
            if b == "clr":
                return [{"Contents": [{"Key": k} for k in sorted(self.cleared)]}] if self.cleared else [{}]
            return [{"Contents": [{"Key": f"discovery-results/AWSLogs/1/Macie/us-east-1/{JOB}/2026-01-01/1.jsonl.gz"}]}]

        h.s3.get_paginator.side_effect = lambda op: Pager(s3_pages)
        h.macie.get_paginator.side_effect = lambda op: Pager([{"findingIds": [f"f{i}" for i in range(len(findings))]}])
        body = gzip.compress("\n".join(json.dumps(r) for r in records).encode())
        h.s3.get_object.return_value = {"Body": mock.Mock(read=lambda: body)}
        h.macie.get_findings.return_value = {"findings": findings}
        h.s3.copy_object.side_effect = lambda **kw: self.cleared.add(kw["Key"])


def sub_event(group="/aws/macie/classificationjobs", job=JOB):
    payload = {"logGroup": group, "logEvents": [{"message": json.dumps({"eventType": "JOB_COMPLETED", "jobId": job})}]}
    return {"awslogs": {"data": base64.b64encode(gzip.compress(json.dumps(payload).encode())).decode()}}


class Base(unittest.TestCase):
    def setUp(self):
        h.COPY_ENABLED = True

    def assertRefused(self, env, event=None, contains=""):
        with self.assertRaises(h.Refused) as cm:
            h.lambda_handler(event or {"jobId": JOB}, None)
        self.assertIn(contains, str(cm.exception))
        h.s3.copy_object.assert_not_called()
        self.assertEqual(env.cleared, set())


class HandlerTests(Base):

    # --- happy paths ---
    def test_copy_enabled_copies_only_unflagged(self):
        env = Env()
        out = h.lambda_handler({"jobId": JOB}, None)
        self.assertEqual(env.cleared, set(RAW) - FLAG)
        self.assertEqual((out["raw"], out["flagged"], out["copied"], out["decision"]), (10, 2, 8, "COPIED"))

    def test_dry_run_runs_guards_but_copies_nothing(self):
        h.COPY_ENABLED = False
        env = Env()
        out = h.lambda_handler({"jobId": JOB}, None)
        self.assertEqual((out["raw"], out["flagged"], out["wouldCopy"], out["decision"]), (10, 2, 8, "DRY_RUN_NO_COPY"))
        h.s3.copy_object.assert_not_called()
        self.assertEqual(env.cleared, set())

    def test_dry_run_still_refuses_on_failed_guard(self):
        h.COPY_ENABLED = False
        env = Env(job_status="RUNNING")
        self.assertRefused(env, contains="not COMPLETE")

    def test_subscription_event(self):
        env = Env()
        self.assertEqual(h.lambda_handler(sub_event(), None)["copied"], 8)

    # --- job identity ---
    def test_job_id_mismatch(self):
        env = Env(param="OTHER-JOB")
        self.assertRefused(env, contains="!= registered job")

    def test_job_id_mismatch_via_subscription_event(self):
        env = Env(param="OTHER-JOB")
        self.assertRefused(env, event=sub_event(), contains="!= registered job")

    def test_placeholder_param(self):
        env = Env(param="PLACEHOLDER-NOT-SET")
        self.assertRefused(env, contains="placeholder")

    def test_wrong_log_group(self):
        env = Env()
        self.assertRefused(env, event=sub_event(group="/other"), contains="unexpected log group")

    # --- job status / log ---
    def test_not_complete(self):
        self.assertRefused(Env(job_status="RUNNING"), contains="not COMPLETE")

    def test_account_error_event(self):
        self.assertRefused(Env(log_types=("JOB_COMPLETED", "ACCOUNT_ACCESS_DENIED")), contains="ACCOUNT_ACCESS_DENIED")

    def test_bucket_error_event(self):
        self.assertRefused(Env(log_types=("JOB_COMPLETED", "BUCKET_ACCESS_DENIED")), contains="BUCKET_ACCESS_DENIED")

    def test_unknown_future_bucket_event_blocks(self):
        self.assertRefused(Env(log_types=("JOB_COMPLETED", "BUCKET_SOMETHING_NEW")), contains="BUCKET_SOMETHING_NEW")

    def test_no_job_completed_in_log(self):
        self.assertRefused(Env(log_types=("JOB_CREATED",)), contains="no JOB_COMPLETED")

    # --- discovery results ---
    def test_missing_result_for_a_raw_key(self):
        self.assertRefused(Env(records=[rec(k) for k in RAW[:-1]]), contains="no discovery result")

    def test_skipped_result(self):
        recs = [rec(k, "SKIPPED" if k == "k7" else "COMPLETE") for k in RAW]
        self.assertRefused(Env(records=recs), contains="non-COMPLETE")

    def test_partial_result(self):
        recs = [rec(k, "PARTIAL" if k == "k7" else "COMPLETE") for k in RAW]
        self.assertRefused(Env(records=recs), contains="non-COMPLETE")

    def test_zero_result_records(self):
        self.assertRefused(Env(records=[]), contains="zero discovery result records")

    def test_result_record_missing_status_field(self):
        recs = [rec(k, drop="status" if k == "k7" else None) for k in RAW]
        self.assertRefused(Env(records=recs), contains="classificationDetails.result.status.code")

    def test_result_record_missing_key_field(self):
        recs = [rec(k, drop="key" if k == "k7" else None) for k in RAW]
        self.assertRefused(Env(records=recs), contains="resourcesAffected.s3Object.key")

    def test_result_record_for_other_job(self):
        recs = [rec(k, job="X" if k == "k7" else JOB) for k in RAW]
        self.assertRefused(Env(records=recs), contains="found under job")

    def test_result_key_not_in_raw(self):
        self.assertRefused(Env(records=[rec(k) for k in RAW] + [rec("ghost")]), contains="not in raw")

    # --- findings ---
    def test_findings_exist_but_zero_keys_parse(self):
        env = Env(findings=[{"resourcesAffected": {}}, {"resourcesAffected": {}}])
        self.assertRefused(env, contains="lacks resourcesAffected")

    def test_findings_listed_but_none_returned(self):
        env = Env(findings=[])
        h.macie.get_paginator.side_effect = lambda op: Pager([{"findingIds": ["f0", "f1"]}])
        self.assertRefused(env, contains="listed but 0 returned")

    def test_finding_not_flagged_by_parsed_results(self):
        # A finding for k5, but results say k5 has no sensitive data: parsing is suspect.
        env = Env(finding_ids=("k1", "k4", "k5"))
        self.assertRefused(env, contains="not flagged by parsed results")

    def test_no_findings_and_none_flagged_copies_everything(self):
        global FLAG
        saved, FLAG = FLAG, set()
        try:
            env = Env(finding_ids=())
            h.macie.get_paginator.side_effect = lambda op: Pager([{}])
            out = h.lambda_handler({"jobId": JOB}, None)
            self.assertEqual((out["flagged"], out["copied"]), (0, 10))
        finally:
            FLAG = saved


class CustomIdentifierTests(Base):
    """Custom data identifier detections must flag an object exactly like managed ones.

    Field path (AWS docs, Macie API Reference "Findings" and User Guide "Schema for
    reporting the location of sensitive data"): classificationDetails.result
    .customDataIdentifiers.{detections[], totalCount}; same schema in discovery results.
    """

    def recs(self, **overrides):
        """Records for RAW; overrides maps key -> kwargs for rec()."""
        return [rec(k, **overrides.get(k, {})) for k in RAW]

    def run_ok(self, records, finding_ids):
        env = Env(records=records, finding_ids=finding_ids)
        return env, h.lambda_handler({"jobId": JOB}, None)

    def test_custom_only_detection_is_flagged_and_not_copied(self):
        recs = self.recs(k7=dict(managed=False, cdi=CDI_HIT))
        env, out = self.run_ok(recs, ("k1", "k4", "k7"))
        self.assertNotIn("k7", env.cleared)
        self.assertEqual(env.cleared, set(RAW) - FLAG - {"k7"})
        self.assertEqual((out["flagged"], out["flaggedByCustomIdentifier"], out["copied"]), (3, 1, 7))

    def test_managed_only_detection_still_flagged(self):
        env, out = self.run_ok(self.recs(), ("k1", "k4"))
        self.assertEqual((out["flagged"], out["flaggedByCustomIdentifier"]), (2, 0))

    def test_both_managed_and_custom_counted_once(self):
        recs = self.recs(k1=dict(cdi=CDI_HIT))  # k1 is also managed-flagged
        env, out = self.run_ok(recs, ("k1", "k4"))
        self.assertEqual((out["flagged"], out["flaggedByCustomIdentifier"]), (2, 1))
        self.assertEqual(env.cleared, set(RAW) - FLAG)

    def test_no_detections_with_absent_or_empty_custom_block_is_copied(self):
        for cdi in ("unset", None, CDI_EMPTY, {}):
            with self.subTest(cdi=cdi):
                recs = self.recs(k8=dict(cdi=cdi))
                env, out = self.run_ok(recs, ("k1", "k4"))
                self.assertIn("k8", env.cleared)
                self.assertEqual(out["flaggedByCustomIdentifier"], 0)

    def test_nonzero_total_with_empty_detections_is_flagged(self):
        recs = self.recs(k7=dict(managed=False, cdi={"detections": [], "totalCount": 3}))
        env, out = self.run_ok(recs, ("k1", "k4", "k7"))
        self.assertNotIn("k7", env.cleared)

    def test_detections_without_total_is_flagged(self):
        recs = self.recs(k7=dict(managed=False, cdi={"detections": CDI_HIT["detections"]}))
        env, out = self.run_ok(recs, ("k1", "k4", "k7"))
        self.assertNotIn("k7", env.cleared)

    def test_custom_finding_not_visible_in_results_is_refused(self):
        # Findings say k7 was hit, results carry no detection for it: still refused.
        recs = self.recs(k7=dict(managed=False, cdi=CDI_EMPTY))
        self.assertRefused(Env(records=recs, finding_ids=("k1", "k4", "k7")), contains="not flagged by parsed results")

    def test_malformed_custom_block_is_refused(self):
        bad = {
            "string": "oops",
            "list": [CDI_HIT],
            "detections_not_list": {"detections": {"name": "x"}, "totalCount": 1},
            "total_string": {"detections": [], "totalCount": "3"},
            "total_bool": {"detections": [], "totalCount": True},
            "total_negative": {"detections": [], "totalCount": -1},
            "total_float": {"detections": [], "totalCount": 1.0},
        }
        for name, cdi in bad.items():
            with self.subTest(case=name):
                env = Env(records=self.recs(k7=dict(cdi=cdi)))
                self.assertRefused(env, contains="customDataIdentifiers")

    def test_malformed_managed_block_still_refused(self):
        recs = self.recs(k7=dict(managed=None))
        recs[7]["classificationDetails"]["result"]["sensitiveData"] = {"category": "X"}
        self.assertRefused(Env(records=recs), contains="sensitiveData is not a list")


if __name__ == "__main__":
    unittest.main()
