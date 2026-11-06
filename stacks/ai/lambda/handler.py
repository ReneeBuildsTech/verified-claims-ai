"""Copy raw -> cleared, but only when every Macie guard passes.

Triggered by a CloudWatch Logs subscription filter on the Macie job-event log
group (/aws/macie/classificationjobs), pattern JOB_COMPLETED. For manual
re-runs, invoke with {"jobId": "<id>"}; every guard below still applies.

Fail-closed: all checks run before the first copy. Any doubt raises Refused
and nothing is copied. Every list/describe call paginates.

COPY_ENABLED=false (dry run): every guard runs and the raw / flagged /
would-copy counts and the decision are logged, but nothing is copied.

Flagged objects (any sensitive-data detection, from discovery results or
findings) are dropped whole: they are never copied to cleared.

Detections come in two places, both under classificationDetails.result in a
discovery-result record and in a finding (same schema, per the Macie docs
"Schema for reporting the location of sensitive data"):
  sensitiveData[].detections[]         managed data identifiers
  customDataIdentifiers.detections[]   custom data identifiers (+ totalCount)
A result record is flagged if either has a detection. customDataIdentifiers is
absent when no custom identifier produced a detection (and in jobs that use
none), so absent/null is "no detections"; any other unexpected shape is Refused.
A finding is flagged by existing at all: every finding for the job ID is a
sensitive-data finding (including SensitiveData:S3Object/CustomIdentifier).
"""
import base64
import gzip
import json
import logging
import os

import boto3
from botocore.exceptions import ClientError

import macie_counts

log = logging.getLogger()
log.setLevel(logging.INFO)

RAW_BUCKET = os.environ["RAW_BUCKET"]
CLEARED_BUCKET = os.environ["CLEARED_BUCKET"]
RESULTS_BUCKET = os.environ["RESULTS_BUCKET"]
RESULTS_PREFIX = os.environ["RESULTS_PREFIX"]  # e.g. "discovery-results/"
MACIE_LOG_GROUP = os.environ["MACIE_LOG_GROUP"]
ACCOUNT_ID = os.environ["ACCOUNT_ID"]
JOB_ID_PARAM = os.environ["JOB_ID_PARAM"]  # SSM parameter holding this stack's job ID
JOB_ID_PLACEHOLDER = os.environ["JOB_ID_PLACEHOLDER"]
COPY_ENABLED = os.environ.get("COPY_ENABLED", "false").strip().lower() == "true"

# BUCKET_MATCHED_THE_CRITERIA is a job *status* event that happens to share the
# BUCKET_ prefix; it is not an error. Everything else under ACCOUNT_* / BUCKET_*
# (including codes AWS adds later) blocks the copy.
BENIGN_PREFIXED_EVENTS = {"BUCKET_MATCHED_THE_CRITERIA"}

macie = boto3.client("macie2")
logs = boto3.client("logs")
s3 = boto3.client("s3")
ssm = boto3.client("ssm")


class Refused(Exception):
    """A guard failed; nothing was copied."""


def _paginate(client, operation, result_key, **kwargs):
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page.get(result_key, [])


def _get(obj, *path):
    """Walk nested dicts; return None if any step is missing."""
    for p in path:
        if not isinstance(obj, dict) or p not in obj:
            return None
        obj = obj[p]
    return obj


def _job_id_from_event(event):
    if "awslogs" in event:
        payload = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
        if payload.get("logGroup") != MACIE_LOG_GROUP:
            raise Refused(f"event from unexpected log group {payload.get('logGroup')!r}")
        ids = set()
        for le in payload.get("logEvents", []):
            msg = json.loads(le["message"])
            if msg.get("eventType") == "JOB_COMPLETED":
                ids.add(msg["jobId"])
        if len(ids) != 1:
            raise Refused(f"expected exactly one JOB_COMPLETED jobId in event, got {sorted(ids)}")
        return ids.pop()
    if "jobId" in event:  # manual re-run
        return event["jobId"]
    raise Refused("event carries no jobId")


def _check_job_identity(job_id):
    """The event's jobId must equal the ID stored in SSM by the job script."""
    try:
        expected = ssm.get_parameter(Name=JOB_ID_PARAM)["Parameter"]["Value"]
    except ClientError as e:
        raise Refused(f"cannot read SSM parameter {JOB_ID_PARAM}: {e}") from e
    if not expected or expected == JOB_ID_PLACEHOLDER:
        raise Refused(f"SSM parameter {JOB_ID_PARAM} still holds the placeholder; no job registered")
    if job_id != expected:
        raise Refused(f"event jobId {job_id!r} != registered job {expected!r}")


def _check_job_status(job_id):
    try:
        job = macie.describe_classification_job(jobId=job_id)
    except ClientError as e:
        raise Refused(f"cannot describe job {job_id}: {e}") from e
    if job.get("jobStatus") != "COMPLETE":
        raise Refused(f"jobStatus is {job.get('jobStatus')!r}, not COMPLETE")


def _job_events(job_id):
    events = []
    kwargs = {"logGroupName": MACIE_LOG_GROUP, "logStreamNames": [job_id]}
    while True:
        resp = logs.filter_log_events(**kwargs)
        for e in resp.get("events", []):
            events.append(json.loads(e["message"]))
        token = resp.get("nextToken")
        if not token:
            return events
        kwargs["nextToken"] = token


def _check_job_log(job_id):
    events = _job_events(job_id)
    types = [e.get("eventType", "") for e in events]
    bad = sorted(
        {
            t
            for t in types
            if (t.startswith("ACCOUNT_") or t.startswith("BUCKET_")) and t not in BENIGN_PREFIXED_EVENTS
        }
    )
    if bad:
        raise Refused(f"job log has error events: {bad}")
    if "JOB_COMPLETED" not in types:
        raise Refused("job log has no JOB_COMPLETED event")
    if "JOB_CANCELLED" in types:
        raise Refused("job log contains JOB_CANCELLED")
    wrong_job = {e.get("jobId") for e in events} - {job_id}
    if wrong_job:
        raise Refused(f"job log stream has events for other jobs: {sorted(wrong_job)}")
    return len(events)


def _raw_keys():
    return {o["Key"] for o in _paginate(s3, "list_objects_v2", "Contents", Bucket=RAW_BUCKET)}


def _result_records(job_id):
    """Yield discovery-result records for job_id from the results repository."""
    needle = f"/{job_id}/"
    prefix = f"{RESULTS_PREFIX}AWSLogs/{ACCOUNT_ID}/Macie/"
    for obj in _paginate(s3, "list_objects_v2", "Contents", Bucket=RESULTS_BUCKET, Prefix=prefix):
        key = obj["Key"]
        if needle not in key or not key.endswith(".jsonl.gz"):
            continue
        body = s3.get_object(Bucket=RESULTS_BUCKET, Key=key)["Body"].read()
        for line in gzip.decompress(body).splitlines():
            if line.strip():
                yield json.loads(line)


def _parse_result(rec, job_id):
    """Return (key, status_code, managed_flagged, custom_flagged). Refused on missing/odd fields."""
    rec_job = _get(rec, "classificationDetails", "jobId")
    bucket = _get(rec, "resourcesAffected", "s3Bucket", "name")
    key = _get(rec, "resourcesAffected", "s3Object", "key")
    code = _get(rec, "classificationDetails", "result", "status", "code")
    missing = [
        name
        for name, val in (
            ("classificationDetails.jobId", rec_job),
            ("resourcesAffected.s3Bucket.name", bucket),
            ("resourcesAffected.s3Object.key", key),
            ("classificationDetails.result.status.code", code),
        )
        if not isinstance(val, str) or not val
    ]
    if missing:
        raise Refused(f"result record lacks expected field(s) {missing}")
    if rec_job != job_id:
        raise Refused(f"result record for job {rec_job!r} found under job {job_id!r}")
    if bucket != RAW_BUCKET:
        raise Refused(f"result record for unexpected bucket {bucket!r}")
    result = _get(rec, "classificationDetails", "result")
    managed = _has_managed_detections(_get(result, "sensitiveData"))
    custom = _has_custom_detections(_get(result, "customDataIdentifiers"))
    return key, code, managed, custom


def _count(value, what):
    """Strictly parse a Macie count (int or ASCII-digit string); Refused otherwise."""
    try:
        return macie_counts.parse_count(value, what)
    except ValueError as e:
        raise Refused(str(e)) from None


def _has_managed_detections(sensitive):
    """True if result.sensitiveData is a non-empty list (any entry flags the object).

    Entries and their detections are shape-checked, and a detection `count`, if
    present, must parse strictly. Counts do not un-flag a managed detection.
    """
    if sensitive is None:
        return False
    if not isinstance(sensitive, list):
        raise Refused("result.sensitiveData is not a list")
    for item in sensitive:
        if not isinstance(item, dict):
            raise Refused("result.sensitiveData entry is not an object")
        detections = item.get("detections")
        if detections is None:
            continue
        if not isinstance(detections, list):
            raise Refused("result.sensitiveData[].detections is not a list")
        for d in detections:
            if not isinstance(d, dict):
                raise Refused("result.sensitiveData[].detections entry is not an object")
            if "count" in d:
                _count(d["count"], "result.sensitiveData[].detections[].count")
    return bool(sensitive)


def _has_custom_detections(cdi):
    """True if result.customDataIdentifiers reports a detection. Absent/null is False.

    Numbers are strings in discovery-result files and ints in GetFindings, so both
    are parsed first and the zero rule applies to the parsed value: flagged if
    totalCount > 0, or any detection has count > 0, or a detection entry carries no
    count at all (unknown count: treated as a hit, fail-closed).
    """
    if cdi is None:
        return False
    if not isinstance(cdi, dict):
        raise Refused("result.customDataIdentifiers is not an object")
    detections = cdi.get("detections")
    if detections is not None and not isinstance(detections, list):
        raise Refused("result.customDataIdentifiers.detections is not a list")
    hit = False
    if "totalCount" in cdi:
        hit = _count(cdi["totalCount"], "result.customDataIdentifiers.totalCount") > 0
    for d in detections or []:
        if not isinstance(d, dict):
            raise Refused("result.customDataIdentifiers.detections entry is not an object")
        if "count" not in d:
            hit = True
        elif _count(d["count"], "result.customDataIdentifiers.detections[].count") > 0:
            hit = True
    return hit


def _analyze_results(job_id, raw_keys):
    """Return (flagged_keys, custom_keys, statuses) from discovery results; Refused on gaps.

    flagged_keys is every object with a managed or custom detection; custom_keys is
    the subset with a custom-identifier detection (for the summary counts only).
    """
    statuses = {}  # key -> list of status codes
    flagged = set()
    custom_keys = set()
    n_records = 0
    for rec in _result_records(job_id):
        n_records += 1
        key, code, managed, custom = _parse_result(rec, job_id)
        statuses.setdefault(key, []).append(code)
        if managed or custom:
            flagged.add(key)
        if custom:
            custom_keys.add(key)
    if n_records == 0:
        raise Refused("zero discovery result records parsed for this job")

    problems = []
    missing = sorted(raw_keys - statuses.keys())
    if missing:
        problems.append(f"{len(missing)} raw key(s) have no discovery result (e.g. {missing[:3]})")
    extra = sorted(statuses.keys() - raw_keys)
    if extra:
        problems.append(f"{len(extra)} result key(s) not in raw (e.g. {extra[:3]})")
    not_complete = sorted(k for k, codes in statuses.items() if any(c != "COMPLETE" for c in codes))
    if not_complete:
        problems.append(f"{len(not_complete)} key(s) with non-COMPLETE status (e.g. {not_complete[:3]})")
    if problems:
        raise Refused("discovery results check failed: " + "; ".join(problems))
    return flagged, custom_keys, statuses


def _flagged_by_findings(job_id):
    ids = list(
        _paginate(
            macie,
            "list_findings",
            "findingIds",
            findingCriteria={"criterion": {"classificationDetails.jobId": {"eq": [job_id]}}},
        )
    )
    keys = set()
    returned = 0
    for start in range(0, len(ids), 50):  # GetFindings accepts up to 50 ids
        for f in macie.get_findings(findingIds=ids[start : start + 50])["findings"]:
            returned += 1
            bucket = _get(f, "resourcesAffected", "s3Bucket", "name")
            key = _get(f, "resourcesAffected", "s3Object", "key")
            if not isinstance(bucket, str) or not isinstance(key, str) or not key:
                raise Refused("finding lacks resourcesAffected.s3Bucket.name / s3Object.key")
            if bucket != RAW_BUCKET:
                raise Refused(f"finding for unexpected bucket {bucket!r}")
            keys.add(key)
    if ids and (returned != len(ids) or not keys):
        raise Refused(f"{len(ids)} finding(s) listed but {returned} returned / {len(keys)} key(s) parsed")
    return keys, len(ids)


def lambda_handler(event, context):
    try:
        job_id = _job_id_from_event(event)
        log.info("checking job %s (COPY_ENABLED=%s)", job_id, COPY_ENABLED)
        _check_job_identity(job_id)
        _check_job_status(job_id)
        n_events = _check_job_log(job_id)

        raw_keys = _raw_keys()
        if not raw_keys:
            raise Refused("raw bucket is empty")

        flagged_results, custom_results, statuses = _analyze_results(job_id, raw_keys)
        analyzed = sum(1 for codes in statuses.values() if all(c == "COMPLETE" for c in codes))
        if analyzed != len(raw_keys):
            raise Refused(f"analyzed objects {analyzed} != raw objects {len(raw_keys)}")

        flagged_findings, n_findings = _flagged_by_findings(job_id)
        # Every finding must be visible in the parsed results; a gap means the
        # result-record parsing is missing detections, so do not trust it.
        unseen = sorted(flagged_findings - flagged_results)
        if unseen:
            raise Refused(f"{len(unseen)} finding key(s) not flagged by parsed results (e.g. {unseen[:3]})")
        flagged = (flagged_results | flagged_findings) & raw_keys
        to_copy = sorted(raw_keys - flagged)
    except Refused as e:
        log.error("REFUSED: %s", e)
        raise

    summary = {
        "jobId": job_id,
        "jobLogEvents": n_events,
        "raw": len(raw_keys),
        "analyzedComplete": analyzed,
        "findings": n_findings,
        "flaggedByResults": len(flagged_results),
        "flaggedByCustomIdentifier": len(custom_results & raw_keys),
        "flaggedByFindings": len(flagged_findings),
        "flagged": len(flagged),
        "wouldCopy": len(to_copy),
    }

    if not COPY_ENABLED:
        summary["decision"] = "DRY_RUN_NO_COPY"
        log.info("DRY RUN: all guards passed; would copy %d of %d, nothing copied. %s", len(to_copy), len(raw_keys), json.dumps(summary))
        return summary

    # All guards passed. Copy only unflagged objects; flagged files are dropped whole.
    for key in to_copy:
        s3.copy_object(
            Bucket=CLEARED_BUCKET,
            Key=key,
            CopySource={"Bucket": RAW_BUCKET, "Key": key},
            ServerSideEncryption="AES256",
        )

    cleared_keys = {o["Key"] for o in _paginate(s3, "list_objects_v2", "Contents", Bucket=CLEARED_BUCKET)}
    leaked = sorted(cleared_keys & flagged)
    if leaked:
        raise RuntimeError(f"flagged keys present in cleared: {leaked[:5]}")
    not_copied = sorted(set(to_copy) - cleared_keys)
    if not_copied:
        raise RuntimeError(f"keys missing from cleared after copy: {not_copied[:5]}")
    summary.update(decision="COPIED", copied=len(to_copy), clearedTotal=len(cleared_keys), flaggedInCleared=0)
    log.info("DONE %s", json.dumps(summary))
    return summary
