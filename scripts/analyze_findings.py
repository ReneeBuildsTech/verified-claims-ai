#!/usr/bin/env python3
"""Reconcile Macie findings for one classification job against the planted-data manifest.

Reproduces, with counts-only output (object keys and type names are printed; no
content values are ever read into the report):

  1. manifest stats (objects, planted-sensitive objects, objects per planted type)
  2. ListFindings (paged) + GetFindings (batches of 50) for the job: objects per
     detection type, from classificationDetails.result.sensitiveData[].detections[].type
     (managed identifiers) and classificationDetails.result.customDataIdentifiers
     .detections[].name (custom identifiers)
  3. managed data identifier inventory and the planted-type -> identifier mapping
  4. per planted type: planted / flagged / missed, false positives, missed keys
  5. job result files (.jsonl.gz) downloaded to captures/raw/, schema check, status
     distribution, flagged set vs the findings' flagged set, foreign records

AWS usage is read-only: macie2 list/get/describe, sts get-caller-identity, and
s3 list/get on the results bucket. Nothing is written to AWS.

Run (never from inside captures/raw/):
    ~/.venvs/vca/bin/python -I scripts/analyze_findings.py --job-id <JOB_ID>
"""
import argparse
import collections
import gzip
import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _load_macie_counts():
    """Load the strict count parser shared with the Lambda (deployed in the same zip).

    Loaded by path so it works under `python -I` (no implicit sys.path entries).
    """
    path = REPO / "stacks" / "ai" / "lambda" / "macie_counts.py"
    spec = importlib.util.spec_from_file_location("macie_counts", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


macie_counts = _load_macie_counts()
parse_count = macie_counts.parse_count
DEFAULT_MANIFEST = REPO / "data" / "manifest.json"
DEFAULT_RAW_DIR = REPO / "captures" / "raw"
DEFAULT_REGION = "us-east-1"
RESULTS_BUCKET_FMT = "verified-claims-ai-macie-results-{account}"
RESULTS_PREFIX = "discovery-results/"

# Planted type -> managed data identifier IDs (as returned by
# list-managed-data-identifiers) that could detect it. The API returns only id and
# category, so this mapping is by identifier name and documented format, not by
# description. Empty list = no managed identifier for that planted type.
PLANTED_TO_MDI = {
    "card_number": ["CREDIT_CARD_NUMBER", "CREDIT_CARD_NUMBER_(NO_KEYWORD)"],
    "bank_account": ["BANK_ACCOUNT_NUMBER"],
    "routing_number": [],
    "health_id_mbi": ["USA_MEDICARE_BENEFICIARY_IDENTIFIER"],
    "health_id_commercial": [],
}
# Identifiers that exist for the same subject but a different format/country, so are
# listed for context and NOT used to match a planted type.
NOT_MAPPED_NOTES = {
    "bank_account": "country-specific *_BANK_ACCOUNT_NUMBER identifiers (non-US formats)",
    "health_id_mbi": "USA_HEALTH_INSURANCE_CLAIM_NUMBER (HICN, a different format)",
}
# Custom data identifiers (stacks/ai/custom_identifiers.tf), by the name Macie reports
# in classificationDetails.result.customDataIdentifiers.detections[].name.
CUSTOM_IDENTIFIER_NAMES = {
    "routing_number": "verified-claims-ai-routing-number",
    "health_id_commercial": "verified-claims-ai-commercial-member-id",
}
# Detection type name -> planted type. Managed identifiers report their ID under
# sensitiveData[].detections[].type (the no-keyword card identifier reports under
# CREDIT_CARD_NUMBER); custom identifiers report their name. The two namespaces are
# merged below: a custom name cannot collide with a managed ID (upper-case ids).
DETECTION_TO_PLANTED = {
    "CREDIT_CARD_NUMBER": "card_number",
    "CREDIT_CARD_NUMBER_(NO_KEYWORD)": "card_number",
    "BANK_ACCOUNT_NUMBER": "bank_account",
    "USA_MEDICARE_BENEFICIARY_IDENTIFIER": "health_id_mbi",
    **{name: planted for planted, name in CUSTOM_IDENTIFIER_NAMES.items()},
}

REQUIRED_RECORD_PATHS = [
    "classificationDetails.jobId",
    "resourcesAffected.s3Bucket.name",
    "resourcesAffected.s3Object.key",
    "classificationDetails.result.status.code",
    "classificationDetails.result.sensitiveData",
]


# ---------------------------------------------------------------- pure parsing

def dig(obj, dotted):
    """Return (found, value) for a dotted path through nested dicts."""
    cur = obj
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False, None
        cur = cur[part]
    return True, cur


def claim_id(key):
    """S3 object key 'CLM-2025-000001.json' -> manifest claim id 'CLM-2025-000001'."""
    name = key.rsplit("/", 1)[-1]
    return name[: -len(".json")] if name.endswith(".json") else name


def load_manifest(path):
    """Return ({claim_id: set(planted types)}, ordered list of planted types)."""
    data = json.loads(Path(path).read_text())
    claims = {cid: set(types) for cid, types in data["claims"].items()}
    types = list(data.get("summary", {}).get("claims_per_type", {})) or sorted(
        {t for ts in claims.values() for t in ts}
    )
    return claims, types


def detection_types(result):
    """Detection type names in a classification result's sensitiveData.

    Counts types, not occurrences (occurrence samples are capped per finding).
    Tolerates a missing or null sensitiveData and missing detections. A detection
    `count`, if present, must parse strictly (int or ASCII-digit string; discovery
    result files use strings, GetFindings ints) or ValueError is raised; as before,
    the count does not decide whether a managed detection counts.
    """
    found = set()
    for category in (result or {}).get("sensitiveData") or []:
        for detection in category.get("detections") or []:
            if "count" in detection:
                parse_count(detection["count"], "sensitiveData[].detections[].count")
            if detection.get("type"):
                found.add(detection["type"])
    return found


def custom_detection_names(result):
    """Custom data identifier names in result.customDataIdentifiers.detections[].

    Path per the AWS docs (Findings API reference; "Schema for reporting the location
    of sensitive data"): classificationDetails.result.customDataIdentifiers
    .detections[].name, shared by findings and discovery results. The whole block is
    absent when no custom identifier detected anything. An entry with no name is
    counted under its arn, or "custom:<unnamed>", so it is never silently dropped.
    A detection whose PARSED count is 0 is not a detection, so "0" and 0 behave the
    same (result files carry digit strings, GetFindings ints). A count that does not
    parse raises ValueError; an entry with no count at all is counted (fail-closed).
    """
    block = (result or {}).get("customDataIdentifiers") or {}
    if "totalCount" in block:
        parse_count(block["totalCount"], "customDataIdentifiers.totalCount")
    names = set()
    for detection in block.get("detections") or []:
        if "count" in detection and parse_count(detection["count"], "customDataIdentifiers.detections[].count") == 0:
            continue
        names.add(detection.get("name") or detection.get("arn") or "custom:<unnamed>")
    return names


def all_detection_names(result):
    """Managed detection types and custom identifier names, as one set of names."""
    return detection_types(result) | custom_detection_names(result)


def names_for(key, result):
    """all_detection_names with the object key added to any parse error (never the value)."""
    try:
        return all_detection_names(result)
    except ValueError as exc:
        raise ValueError(f"{key}: {exc}") from None


def parse_jsonl_gz(data):
    """Yield one dict per JSON line of gzip-compressed bytes. Fail closed.

    Blank lines are skipped; a line that is not a JSON object raises ValueError
    rather than being dropped, so a corrupt file cannot silently shrink the count.
    """
    text = gzip.decompress(data).decode("utf-8")
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {lineno}: not valid JSON ({exc.msg})") from None
        if not isinstance(rec, dict):
            raise ValueError(f"line {lineno}: JSON value is not an object")
        yield rec


def record_origin(rec, job_id):
    """Classify a result record: this-job | other-job | automated-discovery | unknown."""
    _, origin = dig(rec, "classificationDetails.originType")
    _, rec_job = dig(rec, "classificationDetails.jobId")
    if origin and "AUTOMATED" in str(origin).upper():
        return "automated-discovery"
    if not rec_job:  # automated discovery results carry no jobId
        return "automated-discovery" if origin is None else "unknown"
    return "this-job" if rec_job == job_id else "other-job"


def object_types(entries):
    """entries: iterable of (key, set(types)) -> {key: union of types}."""
    merged = collections.defaultdict(set)
    for key, types in entries:
        merged[key].update(types)
    return dict(merged)


def flagged_keys(per_object):
    return {k for k, t in per_object.items() if t}


def reconcile(manifest, per_object, planted_types):
    """Compare manifest to detections. Keys are claim ids.

    A planted type counts as flagged for an object when the object has a detection
    whose DETECTION_TO_PLANTED mapping equals that type.
    """
    by_claim = {claim_id(k): ts for k, ts in per_object.items()}
    det = {c: {DETECTION_TO_PLANTED.get(t) for t in ts} - {None} for c, ts in by_claim.items()}
    unmapped = {c: {t for t in ts if t not in DETECTION_TO_PLANTED} for c, ts in by_claim.items()}
    out = {"types": {}, "clean_flagged": [], "extra_type": {}, "unmapped_only": {}, "unknown_keys": []}
    for t in planted_types:
        planted = {c for c, ts in manifest.items() if t in ts}
        flagged = {c for c in planted if t in det.get(c, set())}
        wrong = {c for c, ds in det.items() if t in ds and t not in manifest.get(c, set())}
        out["types"][t] = {
            "planted": len(planted),
            "flagged": len(flagged),
            "missed": sorted(planted - flagged),
            "detected_not_planted": sorted(wrong),
        }
    for c in sorted(by_claim):
        if c not in manifest:
            out["unknown_keys"].append(c)
        elif not manifest[c] and by_claim[c]:
            out["clean_flagged"].append(c)
    out["extra_type"] = {
        t: v["detected_not_planted"] for t, v in out["types"].items() if v["detected_not_planted"]
    }
    out["unmapped_only"] = {c: sorted(u) for c, u in unmapped.items() if u}
    return out


# ------------------------------------------------------------------- AWS access

def fetch_findings(macie, job_id):
    """Page ListFindings to the end, GetFindings in batches of 50.

    Returns (raw list-findings id count, [reduced finding dicts]). Only keys, type
    names and status are retained.
    """
    criteria = {"criterion": {"classificationDetails.jobId": {"eq": [job_id]}}}
    ids = []
    paginator = macie.get_paginator("list_findings")
    for page in paginator.paginate(findingCriteria=criteria, PaginationConfig={"PageSize": 50}):
        ids.extend(page["findingIds"])
    reduced = []
    for i in range(0, len(ids), 50):
        for f in macie.get_findings(findingIds=ids[i:i + 50])["findings"]:
            cd = f.get("classificationDetails", {})
            result = cd.get("result", {})
            reduced.append({
                "id": f["id"],
                "type": f.get("type"),
                "archived": f.get("archived"),
                "job_id": cd.get("jobId"),
                "key": f["resourcesAffected"]["s3Object"]["key"],
                "bucket": f["resourcesAffected"]["s3Bucket"]["name"],
                "status": (result.get("status") or {}).get("code"),
                "types": names_for(f["resourcesAffected"]["s3Object"]["key"], result),
                "custom": custom_detection_names(result),
            })
    return len(ids), reduced


def list_managed_identifiers(macie):
    items = []
    for page in macie.get_paginator("list_managed_data_identifiers").paginate():
        items.extend(page["items"])
    return items


def list_custom_identifiers(macie):
    """[{id, name}] from ListCustomDataIdentifiers (read-only; not soft-deleted ones)."""
    items = []
    for page in macie.get_paginator("list_custom_data_identifiers").paginate():
        items.extend(page.get("items", []))
    return items


def list_result_objects(s3, bucket, prefix):
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    return keys


# ----------------------------------------------------------------------- report

def wrap_keys(keys, per_line=6, indent="      "):
    return "\n".join(indent + ", ".join(keys[i:i + per_line]) for i in range(0, len(keys), per_line))


def step1(manifest, planted_types):
    sensitive = [c for c, ts in manifest.items() if ts]
    per_type = {t: sum(1 for ts in manifest.values() if t in ts) for t in planted_types}
    sizes = collections.Counter(len(ts) for ts in manifest.values())
    print("== 1. Manifest")
    print(f"objects: {len(manifest)}")
    print(f"planted-sensitive objects: {len(sensitive)}   clean objects: {len(manifest) - len(sensitive)}")
    for t in planted_types:
        print(f"  {t}: {per_type[t]} objects")
    print("planted types per object (n types: objects): "
          + ", ".join(f"{n}: {c}" for n, c in sorted(sizes.items())))


def step2(raw_count, findings, job_id):
    print("\n== 2. Findings")
    print(f"list-findings count: {raw_count}   get-findings returned: {len(findings)}")
    print(f"distinct object keys: {len({f['key'] for f in findings})}   "
          f"findings with a different jobId: {sum(1 for f in findings if f['job_id'] != job_id)}   "
          f"archived: {sum(1 for f in findings if f['archived'])}")
    print("finding types: " + ", ".join(f"{k}: {v}" for k, v in
                                        sorted(collections.Counter(f["type"] for f in findings).items())))
    per_object = object_types((f["key"], f["types"]) for f in findings)
    by_type = collections.Counter(t for ts in per_object.values() for t in ts)
    custom_objs = object_types((f["key"], f["custom"]) for f in findings)
    print("objects per detection type (objects, not occurrences; custom identifiers marked):")
    for t, n in sorted(by_type.items()):
        print(f"  {t}: {n}" + ("   [custom]" if any(t in c for c in custom_objs.values()) else ""))
    print(f"findings with no sensitiveData detections: {sum(1 for f in findings if not f['types'])}")
    return per_object


def step3(identifiers, planted_types, seen_detection_types, custom_identifiers=()):
    ids = {i["id"] for i in identifiers}
    print("\n== 3. Managed data identifiers")
    print(f"count: {len(identifiers)}   by category: "
          + ", ".join(f"{k}: {v}" for k, v in sorted(collections.Counter(i['category'] for i in identifiers).items())))
    country_bank = sorted(i for i in ids if i.endswith("_BANK_ACCOUNT_NUMBER") and i != "BANK_ACCOUNT_NUMBER")
    print(f"country-specific *_BANK_ACCOUNT_NUMBER identifiers: {len(country_bank)}")
    print("planted type -> managed identifier IDs:")
    for t in planted_types:
        mapped = PLANTED_TO_MDI.get(t, [])
        present = [m for m in mapped if m in ids]
        absent = [m for m in mapped if m not in ids]
        line = f"  {t}: " + (", ".join(present) if present else "NONE")
        if absent:
            line += f"   (mapped but not in this account's list: {', '.join(absent)})"
        if t in NOT_MAPPED_NOTES:
            line += f"   [not mapped: {NOT_MAPPED_NOTES[t]}]"
        print(line)
    print("planted types with no managed identifier: "
          + (", ".join(t for t in planted_types if not [m for m in PLANTED_TO_MDI.get(t, []) if m in ids]) or "none"))
    custom_present = {c.get("name") for c in custom_identifiers}
    print(f"custom data identifiers in this account: {len(custom_identifiers)}")
    print("planted type -> custom identifier (name; present in this account?):")
    for t in planted_types:
        name = CUSTOM_IDENTIFIER_NAMES.get(t)
        print(f"  {t}: " + (f"{name}; {'present' if name in custom_present else 'NOT present'}" if name else "none"))
    odd = sorted(t for t in seen_detection_types if t not in ids and t not in custom_present
                 and t not in CUSTOM_IDENTIFIER_NAMES.values())
    print("detection types seen in findings that are neither a managed ID nor a known custom name: "
          + (", ".join(odd) or "none"))


def step4(manifest, per_object, planted_types):
    rec = reconcile(manifest, per_object, planted_types)
    print("\n== 4. Reconciliation (manifest vs findings)")
    print(f"{'type':<22}{'planted':>8}{'flagged':>9}{'missed':>8}{'detected-not-planted':>22}")
    for t in planted_types:
        r = rec["types"][t]
        print(f"{t:<22}{r['planted']:>8}{r['flagged']:>9}{len(r['missed']):>8}{len(r['detected_not_planted']):>22}")
    sensitive = {c for c, ts in manifest.items() if ts}
    flagged = {claim_id(k) for k in flagged_keys(per_object)}
    print(f"objects: planted-sensitive {len(sensitive)}, flagged {len(flagged)}, "
          f"flagged and planted-sensitive {len(flagged & sensitive)}, "
          f"planted-sensitive but not flagged at all {len(sensitive - flagged)}")
    print(f"false positives: flagged objects the manifest lists as clean: {len(rec['clean_flagged'])}")
    if rec["clean_flagged"]:
        print(wrap_keys([c + ".json" for c in rec["clean_flagged"]]))
    print("flagged for a mapped type the manifest does not list: "
          + (", ".join(f"{t}: {len(v)}" for t, v in rec["extra_type"].items()) or "none"))
    for t, v in rec["extra_type"].items():
        print(f"    {t}:")
        print(wrap_keys([c + ".json" for c in v]))
    print(f"flagged for a detection type outside the planted set: {len(rec['unmapped_only'])} objects")
    print(f"flagged keys not in the manifest: {len(rec['unknown_keys'])}")
    print("missed object keys by type:")
    for t in planted_types:
        missed = rec["types"][t]["missed"]
        print(f"  {t} ({len(missed)}):")
        if missed:
            print(wrap_keys([c + ".json" for c in missed]))
    return flagged


def step5(s3, bucket, job_id, raw_dir, findings_flagged, findings_types, download):
    print("\n== 5. Result files")
    keys = list_result_objects(s3, bucket, RESULTS_PREFIX)
    gz = [k for k in keys if k.endswith(".jsonl.gz")]
    mine = [k for k in gz if f"/{job_id}/" in k]
    others = [k for k in gz if k not in mine]
    print(f"objects under {RESULTS_PREFIX}: {len(keys)}   .jsonl.gz: {len(gz)}   "
          f"this job's: {len(mine)}   other paths: {len(others)}   non-.jsonl.gz: {len(keys) - len(gz)}")
    raw_dir = Path(raw_dir)
    if download:
        raw_dir.mkdir(parents=True, exist_ok=True)
    records = []  # (record, source) from this job's files
    foreign = collections.Counter()
    for k in mine + others:
        name = k.rsplit("/", 1)[-1]
        if download and k in mine:
            body = s3.get_object(Bucket=bucket, Key=k)["Body"].read()
            (raw_dir / name).write_bytes(body)
        elif k in mine:
            body = (raw_dir / name).read_bytes()
        else:  # another path: inspect in memory only, never saved
            body = s3.get_object(Bucket=bucket, Key=k)["Body"].read()
        for rec in parse_jsonl_gz(body):
            origin = record_origin(rec, job_id)
            if k in mine and origin == "this-job":
                records.append(rec)
            else:
                foreign[origin if origin != "this-job" else "this-job (in other path)"] += 1
    print(f"files saved to {raw_dir}: {len(mine) if download else 0}   records from this job: {len(records)}")
    print("records under the prefix from another job / automated discovery / unknown: "
          + (", ".join(f"{k}: {v}" for k, v in sorted(foreign.items())) or "none"))

    print("required fields present (records with the path / total):")
    for path in REQUIRED_RECORD_PATHS:
        n = sum(1 for r in records if dig(r, path)[0])
        print(f"  {path}: {n}/{len(records)}")
    rec_keys = [dig(r, "resourcesAffected.s3Object.key")[1] for r in records]
    print(f"distinct object keys: {len(set(rec_keys))}   records per key > 1: "
          f"{sum(1 for n in collections.Counter(rec_keys).values() if n > 1)}")
    codes = collections.Counter(dig(r, "classificationDetails.result.status.code")[1] for r in records)
    print("status code distribution: " + ", ".join(f"{k}: {v}" for k, v in sorted(codes.items(), key=str)))
    buckets = collections.Counter(dig(r, "resourcesAffected.s3Bucket.name")[1] for r in records)
    print("buckets: " + ", ".join(f"{k}: {v}" for k, v in sorted(buckets.items(), key=str)))

    rec_types = object_types(
        (dig(r, "resourcesAffected.s3Object.key")[1],
         names_for(dig(r, "resourcesAffected.s3Object.key")[1], dig(r, "classificationDetails.result")[1]))
        for r in records)
    rec_flagged = flagged_keys(rec_types)
    print("objects per detection type from records (managed + custom): "
          + (", ".join(f"{t}: {n}" for t, n in sorted(
              collections.Counter(t for ts in rec_types.values() for t in ts).items())) or "none"))
    print("records with a customDataIdentifiers block: "
          f"{sum(1 for r in records if dig(r, 'classificationDetails.result.customDataIdentifiers')[0])}"
          f"   with a custom detection: "
          f"{sum(1 for r in records if custom_detection_names(dig(r, 'classificationDetails.result')[1]))}")
    print(f"flagged from records: {len(rec_flagged)}   flagged from findings: {len(findings_flagged)}")
    print(f"in findings not in records: {len(findings_flagged - rec_flagged)}   "
          f"in records not in findings: {len(rec_flagged - findings_flagged)}")
    differ = [k for k in rec_flagged & findings_flagged if rec_types[k] != findings_types[k]]
    print(f"flagged in both but detection type sets differ: {len(differ)}")
    print(f"records with no detections (not flagged): "
          f"{sum(1 for k, v in rec_types.items() if not v)}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--job-id", required=True)
    ap.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    ap.add_argument("--raw-dir", default=str(DEFAULT_RAW_DIR))
    ap.add_argument("--results-bucket", help="default: verified-claims-ai-macie-results-<account>")
    ap.add_argument("--region", default=DEFAULT_REGION)
    ap.add_argument("--no-download", action="store_true",
                    help="parse files already in --raw-dir instead of downloading them")
    args = ap.parse_args(argv)

    import boto3  # imported late so the parsing helpers import without boto3

    session = boto3.Session(region_name=args.region)
    account = session.client("sts").get_caller_identity()["Account"]
    bucket = args.results_bucket or RESULTS_BUCKET_FMT.format(account=account)
    macie, s3 = session.client("macie2"), session.client("s3")

    manifest, planted_types = load_manifest(args.manifest)
    print(f"job: {args.job_id}   region: {args.region}   results bucket: {bucket}\n")
    step1(manifest, planted_types)
    raw_count, findings = fetch_findings(macie, args.job_id)
    per_object = step2(raw_count, findings, args.job_id)
    seen = {t for ts in per_object.values() for t in ts}
    step3(list_managed_identifiers(macie), planted_types, seen, list_custom_identifiers(macie))
    flagged = step4(manifest, per_object, planted_types)
    step5(s3, bucket, args.job_id, args.raw_dir,
          flagged_keys(per_object), per_object, download=not args.no_download)
    return 0


if __name__ == "__main__":
    sys.exit(main())
