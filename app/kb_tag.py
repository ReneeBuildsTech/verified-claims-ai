#!/usr/bin/env python3
"""Tag each cleared claim with its line of business, for filtered retrieval.

Flow
  1. Assume the kb-tag role.
  2. List the whole cleared bucket. Claim objects end in .json and do not end in
     .metadata.json.
  3. Read and classify every claim from the loss type its adjuster_note names
     (whole words, case-insensitive):
       property  water damage, wind damage, fire, theft
       auto      collision, glass breakage
  4. With --apply, write <key>.metadata.json beside each claim.

All or nothing: every claim is read and classified before anything is written. If
a claim is unreadable, has no adjuster_note, or names zero or more than one loss
type, or if there are no claims, nothing is written. A write that fails part way
stops the run; rerunning overwrites the same files. Nothing is ever deleted.

Dry run by default: only --apply writes.

Output is counts only. Failures name claim file names and a reason. The bucket
name, ARNs, note text and AWS error messages are never printed.

Exit status: 0 done, 1 error, 2 usage error.

Configuration (flag, else environment variable; no account-specific defaults):
  --bucket     CLEARED_BUCKET
  --role-arn   KB_TAG_ROLE_ARN
  --region     AWS_REGION        default: us-east-1

boto3 and the standard library only. Tests: python -I -B app/tests/test_kb_tag.py
"""
import argparse
import json
import os
import re
import sys

DEFAULT_REGION = "us-east-1"
ROLE_SESSION_NAME = "kb-tag-cli"
METADATA_SUFFIX = ".metadata.json"
METADATA_CONTENT_TYPE = "application/json"

EXIT_OK, EXIT_ERROR = 0, 1

LINES = ("property", "auto")
# The keys must equal LOSS_TYPES in data/generate.py (the tests check this).
LINE_BY_LOSS_TYPE = {
    "water damage": "property",
    "wind damage": "property",
    "fire": "property",
    "theft": "property",
    "collision": "auto",
    "glass breakage": "auto",
}
LOSS_PATTERNS = {
    loss: re.compile(r"\b" + r"\s+".join(loss.split()) + r"\b", re.IGNORECASE)
    for loss in LINE_BY_LOSS_TYPE
}


class CliError(Exception):
    """A problem reported on stderr. Its text must be safe to print."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's own message can echo an argument, which may be a bucket or ARN.
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: invalid arguments\n")


def build_parser():
    p = Parser(prog="kb_tag", description="Tag cleared claims with their line of business.")
    p.add_argument("--apply", action="store_true", help="write the metadata files (default: dry run)")
    p.add_argument("--bucket")
    p.add_argument("--role-arn")
    p.add_argument("--region")
    return p


def resolve_config(args, env):
    cfg = {
        "bucket": args.bucket or env.get("CLEARED_BUCKET"),
        "role_arn": args.role_arn or env.get("KB_TAG_ROLE_ARN"),
        "region": args.region or env.get("AWS_REGION") or DEFAULT_REGION,
        "apply": args.apply,
    }
    missing = [k for k in ("bucket", "role_arn") if not cfg[k]]
    if missing:
        raise CliError("missing configuration: " + ", ".join(missing))
    return cfg


def make_clients(cfg):
    """Assume the kb-tag role and return an S3 client."""
    import boto3

    creds = boto3.client("sts", region_name=cfg["region"]).assume_role(
        RoleArn=cfg["role_arn"], RoleSessionName=ROLE_SESSION_NAME, DurationSeconds=3600
    )["Credentials"]
    session = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=cfg["region"],
    )
    return session.client("s3")


def error_code(exc):
    """The AWS error code, else the exception type. Never the message."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict) and response.get("Error", {}).get("Code"):
        return response["Error"]["Code"]
    return type(exc).__name__


def file_name(key):
    return key.rsplit("/", 1)[-1]


def list_keys(s3, bucket):
    keys, page = [], {}
    while True:
        response = s3.list_objects_v2(Bucket=bucket, **page)
        keys += [item["Key"] for item in response.get("Contents", [])]
        if not response.get("IsTruncated"):
            return keys
        page = {"ContinuationToken": response["NextContinuationToken"]}


def sort_keys(keys):
    """(claim keys, orphan metadata count, other object count)."""
    claims = [k for k in keys if k.endswith(".json") and not k.endswith(METADATA_SUFFIX)]
    metadata = [k for k in keys if k.endswith(METADATA_SUFFIX)]
    known = set(claims)
    orphans = sum(k[: -len(METADATA_SUFFIX)] not in known for k in metadata)
    return claims, orphans, len(keys) - len(claims) - len(metadata)


def classify(note):
    """The distinct loss types a note names."""
    return [loss for loss, pattern in LOSS_PATTERNS.items() if pattern.search(note)]


def claim_line(body):
    """The line for one claim object; CliError with the reason if it has none."""
    try:
        claim = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        raise CliError("unreadable: not valid JSON") from None
    note = claim.get("adjuster_note") if isinstance(claim, dict) else None
    if not isinstance(note, str) or not note.strip():
        raise CliError("no adjuster_note")
    found = classify(note)
    if not found:
        raise CliError("names no loss type")
    if len(found) > 1:
        raise CliError("names more than one loss type")
    return LINE_BY_LOSS_TYPE[found[0]]


def classify_claims(s3, bucket, keys):
    """{key: line} for every claim; CliError naming all the claims that failed."""
    lines, failures = {}, []
    for key in keys:
        try:
            try:
                body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            except Exception as exc:
                raise CliError(f"unreadable: {error_code(exc)}") from None
            lines[key] = claim_line(body)
        except CliError as exc:
            failures.append(f"  {file_name(key)}: {exc}")
    if failures:
        head = f"{len(failures)} of {len(keys)} claims failed; nothing was written"
        raise CliError("\n".join([head] + failures))
    return lines


def metadata_body(line):
    return json.dumps(
        {"metadataAttributes": {"line": {"value": {"type": "STRING", "stringValue": line}, "includeForEmbedding": False}}}
    ).encode("utf-8")


def write_metadata(s3, bucket, lines):
    """Write one metadata file per claim and return how many."""
    for written, (key, line) in enumerate(lines.items()):
        try:
            s3.put_object(
                Bucket=bucket,
                Key=key + METADATA_SUFFIX,
                Body=metadata_body(line),
                ContentType=METADATA_CONTENT_TYPE,
            )
        except Exception as exc:
            raise CliError(
                f"write failed for {file_name(key)}: {error_code(exc)}; "
                f"{written} of {len(lines)} metadata files were written"
            ) from None
    return len(lines)


def tag(cfg, s3):
    """Classify every claim, write if cfg["apply"], and return the counts."""
    keys, orphans, skipped = sort_keys(list_keys(s3, cfg["bucket"]))
    if not keys:
        raise CliError("no claims found; nothing was written")
    lines = classify_claims(s3, cfg["bucket"], keys)
    written = write_metadata(s3, cfg["bucket"], lines) if cfg["apply"] else 0
    return {
        "apply": cfg["apply"],
        "claims": len(lines),
        "per_line": {name: sum(v == name for v in lines.values()) for name in LINES},
        "written": written,
        "orphans": orphans,
        "skipped": skipped,
    }


def render(result):
    mode = "apply" if result["apply"] else "dry run (nothing written; use --apply to write)"
    return "\n".join(
        [f"Mode: {mode}", f"Claims: {result['claims']}"]
        + [f"  {name}: {count}" for name, count in result["per_line"].items()]
        + [
            f"Metadata files written: {result['written']}",
            f"Orphan metadata files: {result['orphans']}",
            f"Other objects skipped: {result['skipped']}",
        ]
    )


def main(argv=None, env=None, clients=None, out=None, err=None):
    out = out or sys.stdout
    err = err or sys.stderr
    env = os.environ if env is None else env
    args = build_parser().parse_args(argv)
    try:
        cfg = resolve_config(args, env)
        s3 = clients(cfg) if clients else make_clients(cfg)
        result = tag(cfg, s3)
    except CliError as exc:
        print(f"error: {exc}", file=err)
        return EXIT_ERROR
    except Exception as exc:  # botocore errors and friends: their messages can name the bucket or an ARN
        print(f"error: {error_code(exc)}", file=err)
        return EXIT_ERROR
    print(render(result), file=out)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
