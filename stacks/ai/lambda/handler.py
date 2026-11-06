"""Copy raw -> cleared, but only when every Macie guard passes.

Triggered by a CloudWatch Logs subscription filter on the Macie job-event log
group (/aws/macie/classificationjobs), pattern JOB_COMPLETED. For manual
re-runs, invoke with {"jobId": "<id>"}; every guard below still applies.

Fail-closed: all checks run before the first copy. Any doubt raises Refused
and nothing is copied. Every list/describe call paginates.

Flagged objects (any sensitive-data detection, from discovery results or
findings) are dropped whole: they are never copied to cleared.
"""
import base64
import gzip
import json
import logging
import os

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

RAW_BUCKET = os.environ["RAW_BUCKET"]
CLEARED_BUCKET = os.environ["CLEARED_BUCKET"]
RESULTS_BUCKET = os.environ["RESULTS_BUCKET"]
RESULTS_PREFIX = os.environ["RESULTS_PREFIX"]  # e.g. "discovery-results/"
MACIE_JOB_NAME = os.environ["MACIE_JOB_NAME"]
MACIE_LOG_GROUP = os.environ["MACIE_LOG_GROUP"]
ACCOUNT_ID = os.environ["ACCOUNT_ID"]
REGION = os.environ["AWS_REGION"]
JOB_TAG_KEY = os.environ["JOB_TAG_KEY"]
JOB_TAG_VALUE = os.environ["JOB_TAG_VALUE"]

# BUCKET_MATCHED_THE_CRITERIA is a job *status* event that happens to share the
# BUCKET_ prefix; it is not an error. Everything else under ACCOUNT_* / BUCKET_*
# (including codes AWS adds later) blocks the copy.
BENIGN_PREFIXED_EVENTS = {"BUCKET_MATCHED_THE_CRITERIA"}

macie = boto3.client("macie2")
logs = boto3.client("logs")
s3 = boto3.client("s3")


class Refused(Exception):
    """A guard failed; nothing was copied."""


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


def _check_job(job_id):
    try:
        job = macie.describe_classification_job(jobId=job_id)
    except ClientError as e:
        raise Refused(f"cannot describe job {job_id}: {e}") from e
    problems = []
    if job.get("jobStatus") != "COMPLETE":
        problems.append(f"jobStatus is {job.get('jobStatus')!r}, not COMPLETE")
    if job.get("name") != MACIE_JOB_NAME:
        problems.append(f"job name {job.get('name')!r} is not {MACIE_JOB_NAME!r}")
    if (job.get("tags") or {}).get(JOB_TAG_KEY) != JOB_TAG_VALUE:
        problems.append(f"job lacks tag {JOB_TAG_KEY}={JOB_TAG_VALUE}")
    if job.get("jobType") != "ONE_TIME":
        problems.append(f"jobType is {job.get('jobType')!r}")
    defs = job.get("s3JobDefinition", {}).get("bucketDefinitions", [])
    if defs != [{"accountId": ACCOUNT_ID, "buckets": [RAW_BUCKET]}]:
        problems.append(f"job scope is not exactly the raw bucket: {defs}")
    if job.get("s3JobDefinition", {}).get("bucketCriteria"):
        problems.append("job uses runtime bucket criteria")
    if job.get("managedDataIdentifierSelector") != "ALL":
        problems.append(f"managedDataIdentifierSelector is {job.get('managedDataIdentifierSelector')!r}")
    if problems:
        raise Refused("job check failed: " + "; ".join(problems))
    return job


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


def _paginate(client, operation, result_key, **kwargs):
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page.get(result_key, [])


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


def _analyze_results(job_id, raw_keys):
    """Return (flagged_keys, statuses) from discovery results; Refused on gaps."""
    statuses = {}  # key -> list of status codes
    flagged = set()
    foreign = set()
    for rec in _result_records(job_id):
        cd = rec.get("classificationDetails", {})
        if cd.get("jobId") != job_id:
            continue
        aff = rec.get("resourcesAffected", {})
        bucket = aff.get("s3Bucket", {}).get("name")
        key = aff.get("s3Object", {}).get("key")
        if bucket != RAW_BUCKET or key is None:
            foreign.add((bucket, key))
            continue
        result = cd.get("result", {})
        statuses.setdefault(key, []).append(result.get("status", {}).get("code"))
        if result.get("sensitiveData"):
            flagged.add(key)

    problems = []
    if foreign:
        problems.append(f"{len(foreign)} result record(s) for unexpected bucket/key")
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
    return flagged, statuses


def _flagged_by_findings(job_id):
    ids = [
        i
        for i in _paginate(
            macie,
            "list_findings",
            "findingIds",
            findingCriteria={
                "criterion": {"classificationDetails.jobId": {"eq": [job_id]}}
            },
        )
    ]
    keys = set()
    for start in range(0, len(ids), 50):  # GetFindings accepts up to 50 ids
        for f in macie.get_findings(findingIds=ids[start : start + 50])["findings"]:
            aff = f.get("resourcesAffected", {})
            if aff.get("s3Bucket", {}).get("name") == RAW_BUCKET:
                keys.add(aff["s3Object"]["key"])
    return keys, len(ids)


def lambda_handler(event, context):
    try:
        job_id = _job_id_from_event(event)
        log.info("checking job %s", job_id)
        _check_job(job_id)
        n_events = _check_job_log(job_id)

        raw_keys = _raw_keys()
        if not raw_keys:
            raise Refused("raw bucket is empty")

        flagged_results, statuses = _analyze_results(job_id, raw_keys)
        analyzed = sum(1 for codes in statuses.values() if all(c == "COMPLETE" for c in codes))
        if analyzed != len(raw_keys):
            raise Refused(f"analyzed objects {analyzed} != raw objects {len(raw_keys)}")

        flagged_findings, n_findings = _flagged_by_findings(job_id)
        flagged = (flagged_results | flagged_findings) & raw_keys
        to_copy = sorted(raw_keys - flagged)
    except Refused as e:
        log.error("REFUSED: %s", e)
        raise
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
    summary = {
        "jobId": job_id,
        "jobLogEvents": n_events,
        "raw": len(raw_keys),
        "analyzedComplete": analyzed,
        "flaggedByResults": len(flagged_results),
        "findings": n_findings,
        "flaggedByFindings": len(flagged_findings),
        "flagged": len(flagged),
        "copied": len(to_copy),
        "clearedTotal": len(cleared_keys),
        "flaggedInCleared": 0,
    }
    log.info("DONE %s", json.dumps(summary))
    return summary
