#!/usr/bin/env python3
"""Fake `aws` CLI for testing scripts/macie_job.sh offline.

State comes from the JSON file in $FAKE_STATE:
  {"jobs": {"<jobId>": {<describe-classification-job response>}}}
list-classification-jobs returns JobSummary-shaped items built from those jobs
and, like the real API, WITHOUT a `tags` field. describe-classification-job
returns the full record, WITH `tags`. `--query` is evaluated with real JMESPath
and `--output text` is formatted like the AWS CLI (tab-joined scalars, "None"
for null). Every call is appended to $FAKE_LOG; update-classification-job and
ssm put-parameter are recorded and applied to the state.

Needs the `jmespath` package (pip install jmespath; boto3 depends on it).
"""
import json
import os
import sys

import jmespath


def opt(args, name):
    return args[args.index(name) + 1] if name in args else None


def text(value):
    if value is None:
        return "None"
    if isinstance(value, list):
        return "\t".join(text(v) if not isinstance(v, (list, dict)) else json.dumps(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value)
    if isinstance(value, bool):
        return str(value).lower()
    return str(value)


def emit(args, data):
    q = opt(args, "--query")
    if q:
        data = jmespath.search(q, data)
    if opt(args, "--output") == "text":
        print(text(data))
    else:
        print(json.dumps(data, indent=2))


def main():
    args = sys.argv[1:]
    with open(os.environ["FAKE_LOG"], "a") as f:
        f.write("aws " + " ".join(args) + "\n")
    state_path = os.environ["FAKE_STATE"]
    state = json.load(open(state_path))
    jobs = state["jobs"]
    svc, op = args[0], args[1]

    if (svc, op) == ("macie2", "list-classification-jobs"):
        fc = json.loads(opt(args, "--filter-criteria") or "{}")
        names = None
        for inc in fc.get("includes", []):
            if inc["key"] == "name" and inc["comparator"] == "EQ":
                names = inc["values"]
        items = [
            {k: j[k] for k in ("jobId", "jobStatus", "jobType", "name", "createdAt") if k in j}
            for j in jobs.values()
            if names is None or j.get("name") in names
        ]
        emit(args, {"items": items})
    elif (svc, op) == ("macie2", "describe-classification-job"):
        job = jobs.get(opt(args, "--job-id"))
        if job is None:
            print("ResourceNotFoundException", file=sys.stderr)
            sys.exit(254)
        emit(args, job)
    elif (svc, op) == ("macie2", "create-classification-job"):
        new = {
            "jobId": "NEWJOB",
            "jobStatus": "RUNNING",
            "jobType": "ONE_TIME",
            "name": opt(args, "--name"),
            "tags": dict(kv.split("=") for kv in opt(args, "--tags").split(",")),
            "managedDataIdentifierSelector": opt(args, "--managed-data-identifier-selector") or "RECOMMENDED",
            "samplingPercentage": int(opt(args, "--sampling-percentage") or 100),
        }
        jobs["NEWJOB"] = new
        json.dump(state, open(state_path, "w"))
        emit(args, {"jobId": "NEWJOB"})
    elif (svc, op) == ("macie2", "update-classification-job"):
        jobs[opt(args, "--job-id")]["jobStatus"] = opt(args, "--job-status")
        json.dump(state, open(state_path, "w"))
    elif (svc, op) == ("ssm", "put-parameter"):
        pass
    else:
        print(f"fake aws: unhandled {svc} {op}", file=sys.stderr)
        sys.exit(2)


main()
