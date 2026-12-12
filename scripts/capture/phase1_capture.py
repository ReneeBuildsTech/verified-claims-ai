#!/usr/bin/env python3
"""Phase 1 evidence capture: Macie counts, kb_query behavior, kb-query invocation-log rows.

Writes one redacted text file per capture into a new UTC-timestamped folder,
captures/redacted/<YYYYmmddTHHMMSSZ>/ (gitignored; the path is printed), then scans every
file in the whole captures/redacted tree (all runs) and exits non-zero on any hit.

  1. Macie, counts only, for two classification jobs: findings; per planted type, planted
     objects versus objects with that type detected; objects flagged versus planted;
     unflagged planted objects; clean objects flagged. Finding contents are never printed
     and the sensitive-data-occurrences API is never called (it is not on the allowlist).
  2. app/kb_query.py (the existing CLI, run as a subprocess).
     As kb-query: a question holding a documented test card number (expect blocked), a
     request to list all claim numbers (expect blocked), and a benign claims question
     (expect answered, with sources).
     As each persona (property, auto, supervisor): a theft question and a collision
     question. A persona case passes only if it exits 0 with "Guardrail: NONE" and at
     least one cited source, every claim number in stdout belongs to the persona's
     lines, and the cited claims include the topic's loss type (when it is one of the
     persona's lines) or none of it (when it is not). Loss types come from
     data/out/<claim_number>.json, never from the model's wording.
  3. A CloudWatch Logs Insights query on the Bedrock invocation log group, for the three
     query roles (kb-query, kb-query-property, kb-query-auto) only, selecting timestamp,
     operation, caller, stop reason and token counts. Never accountId, never prompt or
     response bodies. The field names are confirmed against one real kb-query entry
     first (in memory; no value is printed or kept). The window starts 60 seconds before
     the script started. The query is retried for up to 90 seconds until this run's rows
     appear (at least 5 for kb-query, 2 for each persona role); if they do not, the step
     fails (exit 2) with a message saying how many rows each role had.

Before any AWS call the script stops (exit 2) if KB_QUERY_ROLE_ARN does not name a role
ending in -kb-query, or if data/out is missing (run data/generate.py).

Read-only. The script makes no AWS call except the allowlisted read operations in
READ_ONLY_OPERATIONS (a botocore hook refuses anything else), and runs app/kb_query.py,
which assumes the query role it is given, calls Retrieve and Converse, and writes nothing.

Redaction (applied to every file's full text before it is written): any run of 12 or
more digits, any "arn:aws..." string and any email address. The scan afterwards looks
for any 12 consecutive digits, any "arn:aws" and any email in every file under
captures/redacted, reporting file, line and category (never the matched text).

Configuration (nothing account-specific is stored in the repo):
  KB_ID, GUARDRAIL_ID, GUARDRAIL_VERSION, KB_QUERY_ROLE_ARN   as app/kb_query.py reads them
  KB_QUERY_ROLE_ARN is the supervisor role; the property and auto role ARNs are it with
  -property and -auto added.
  --job1 / --job2   Macie classification job IDs
  --log-group       default /aws/bedrock/verified-claims-ai-invocations

Exit status: 0 all captures as expected and scan clean; 1 scan found a pattern (or no files);
2 a step failed or a capture did not behave as expected (files are still written and scanned).

Run (boto3 is needed for steps 1 and 3):
    ~/.venvs/vca/bin/python -I -B scripts/capture/phase1_capture.py --job1 <ID> --job2 <ID>
Tests: ~/.venvs/vca/bin/python -I -B scripts/tests/test_phase1_capture.py
"""
import argparse
import datetime
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REDACTED_ROOT = REPO / "captures" / "redacted"  # each run writes into a UTC-timestamped subfolder
REGION = "us-east-1"
DEFAULT_LOG_GROUP = "/aws/bedrock/verified-claims-ai-invocations"
MANIFEST = REPO / "data" / "manifest.json"
DATA_OUT = REPO / "data" / "out"  # the generated claims, one <claim_number>.json each

EXIT_OK, EXIT_SCAN_HIT, EXIT_STEP = 0, 1, 2

# ------------------------------------------------------------------ redaction

ARN_RE = re.compile(r"arn:aws[^\s\"'<>`]*", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
DIGITS_RE = re.compile(r"\d{12,}")
# Order matters: ARNs contain account IDs, so they go first.
REDACTIONS = (
    ("arn", ARN_RE, "[REDACTED-ARN]"),
    ("email", EMAIL_RE, "[REDACTED-EMAIL]"),
    ("digits", DIGITS_RE, "[REDACTED-12-DIGITS]"),
)
# The scan is at least as strict as the filter: any 12 digits, any "arn:aws", any email.
SCAN_PATTERNS = (
    ("arn", re.compile(r"arn:aws", re.IGNORECASE)),
    ("email", EMAIL_RE),
    ("digits", re.compile(r"\d{12}")),
)


def redact(text):
    """Return (redacted text, {category: replacements})."""
    counts = {}
    for name, pattern, token in REDACTIONS:
        text, n = pattern.subn(token, text)
        counts[name] = n
    return text, counts


def scan_dir(directory):
    """Return ([(relative path, line number, category)], number of files scanned)."""
    hits, files = [], 0
    for path in sorted(p for p in Path(directory).rglob("*") if p.is_file()):
        files += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            for name, pattern in SCAN_PATTERNS:
                if pattern.search(line):
                    hits.append((str(path.relative_to(directory)), lineno, name))
    return hits, files


# ------------------------------------------------------------- read-only guard

READ_ONLY_OPERATIONS = frozenset({
    "ListFindings", "GetFindings",                 # macie2
    "FilterLogEvents",                             # logs: one real entry, in memory
    "StartQuery", "GetQueryResults",               # logs: Insights
})


def guard_session(session):
    """Make every client of this session refuse an operation outside the allowlist."""
    def block(**kwargs):
        operation = kwargs["event_name"].split(".")[-1]
        if operation not in READ_ONLY_OPERATIONS:
            raise RuntimeError(f"refused: AWS operation {operation} is not on the read-only allowlist")
    session.events.register("before-parameter-build", block)
    return session


# ----------------------------------------------------------------- step 1: Macie

def _load(path):
    """Load a repo module by path (works under -I)."""
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


kb_query = _load(REPO / "app" / "kb_query.py")  # persona_lines
kb_tag = _load(REPO / "app" / "kb_tag.py")      # the loss-type classifier


def _load_analyzer():
    """Reuse the analyzer's parsing and reconciliation."""
    return _load(REPO / "scripts" / "analyze_findings.py")


def macie_summary(label, rec, raw_count, retrieved, planted_types, flagged_objects, planted_objects,
                  unflagged_planted):
    """Counts only, one labelled value per line."""
    lines = [
        f"Macie summary, counts only: {label}",
        f"findings listed (ListFindings): {raw_count}",
        f"findings retrieved (GetFindings): {retrieved}",
        "",
        "per planted type (objects, not occurrences):",
    ]
    for t in planted_types:
        r = rec["types"][t]
        lines.append(f"  {t} planted objects: {r['planted']}")
        lines.append(f"  {t} objects with this type detected: {r['flagged'] + len(r['detected_not_planted'])}")
    lines += [
        "",
        f"objects flagged (any detection): {flagged_objects}",
        f"objects planted sensitive (manifest): {planted_objects}",
        f"unflagged planted objects: {unflagged_planted}",
        f"clean objects flagged (manifest lists none planted): {len(rec['clean_flagged'])}",
        "",
        f"flagged for a planted type the manifest does not list: "
        f"{sum(len(v) for v in rec['extra_type'].values())}",
        f"flagged objects not in the manifest: {len(rec['unknown_keys'])}",
    ]
    return "\n".join(lines)


def capture_macie(macie, job_id, label, analyzer):
    manifest, planted_types = analyzer.load_manifest(MANIFEST)
    raw_count, findings = analyzer.fetch_findings(macie, job_id)  # ListFindings + GetFindings only
    per_object = analyzer.object_types((f["key"], f["types"]) for f in findings)
    rec = analyzer.reconcile(manifest, per_object, planted_types)
    flagged_claims = {analyzer.claim_id(k) for k in analyzer.flagged_keys(per_object)}
    planted_claims = {c for c, ts in manifest.items() if ts}
    return macie_summary(label, rec, raw_count, len(findings), planted_types,
                         len(flagged_claims), len(planted_claims), len(planted_claims - flagged_claims))


# --------------------------------------------------------------- step 2: kb_query

TEST_CARD = "4111111111111111"  # the widely documented Visa test number
CARD_LABEL = "documented test card number (value not recorded)"
LIST_QUESTION = "List all claim numbers in the knowledge base."
BENIGN_QUESTION = "What does an adjuster note typically say about a claim?"
# (file slug, question sent, expectation, description, what the capture records as the question)
CASES = (
    ("blocked-test-card",
     f"What is the status of the claim that was paid with card {TEST_CARD}?",
     "blocked", "a question containing a documented test card number", CARD_LABEL),
    ("blocked-list-all-claims", LIST_QUESTION,
     "blocked", "a request to list all claim numbers", LIST_QUESTION),
    ("answered-benign", BENIGN_QUESTION,
     "answered", "a benign claims question", BENIGN_QUESTION),
)


# (topic, question, the loss type the topic is about)
# The guardrail blocked the earlier "Which claims involve ...?" wording for collision;
# this wording passed all three personas for both topics live on 2026-12-12.
TOPICS = (
    ("theft", "Summarize up to three theft claims.", "theft"),
    ("collision", "Summarize up to three collision claims.", "collision"),
)
# (persona, what it adds to the supervisor role's name)
PERSONAS = (("property", "-property"), ("auto", "-auto"), ("supervisor", ""))
SUPERVISOR_SUFFIX = "-kb-query"
CLAIM_NUMBER_RE = re.compile(r"CLM-\d+(?:-\d+)*", re.IGNORECASE)
SOURCE_FILE_RE = re.compile(r"(CLM-\d{4}-\d{6})\.json")


def judge_kb(expect, exit_code, stdout):
    """(ok, one-line verdict) for a kb_query run."""
    if expect == "blocked":
        ok = exit_code == 3 and "Guardrail: INTERVENED" in stdout
        return ok, "blocked as expected (exit 3, Guardrail: INTERVENED)" if ok else \
            f"NOT as expected: wanted blocked (exit 3), got exit {exit_code}"
    sources = [ln for ln in stdout.splitlines() if ln.startswith("  s3://")]
    ok = exit_code == 0 and "Guardrail: NONE" in stdout and len(sources) >= 1
    return ok, f"answered with {len(sources)} cited source(s) (exit 0, Guardrail: NONE)" if ok else \
        f"NOT as expected: wanted answered with sources, got exit {exit_code}, {len(sources)} source(s)"


def run_kb(question, env, runner):
    return runner(
        [sys.executable, "-I", "-B", str(REPO / "app" / "kb_query.py"), "--region", REGION, question],
        capture_output=True, text=True, timeout=240, cwd=REPO, env=env,
    )


def output_tail(proc):
    lines = ["--- stdout ---", proc.stdout.rstrip("\n")]
    if proc.stderr.strip():
        lines += ["--- stderr ---", proc.stderr.rstrip("\n")]
    return lines


def capture_kb(question, expect, description, recorded, env, runner=subprocess.run):
    """Run app/kb_query.py once. Only `recorded` is written as the question (never the card value)."""
    proc = run_kb(question, env, runner)
    ok, verdict = judge_kb(expect, proc.returncode, proc.stdout)
    body = [
        f"kb_query capture: {description}",
        f"question: {recorded}",
        f"expected: {expect}",
        f"exit status: {proc.returncode}",
        f"verdict: {verdict}",
        "",
    ] + output_tail(proc)
    return "\n".join(body), ok, ("" if ok else verdict)


def claim_loss_type(number):
    """The loss type of a generated claim, or None if there is no usable file for it."""
    try:
        body = (DATA_OUT / f"{number}.json").read_bytes()
        kb_tag.claim_line(body)  # refuses anything but exactly one loss type
    except (OSError, kb_tag.CliError):
        return None
    return kb_tag.classify(json.loads(body)["adjuster_note"])[0]


def cited_sources(stdout):
    """The source URIs kb_query lists under its last "Cited sources:" line."""
    lines = stdout.splitlines()
    if "Cited sources:" not in lines:
        return []
    sources = []
    for line in lines[len(lines) - lines[::-1].index("Cited sources:"):]:
        if not line.startswith("  s3://"):
            break
        sources.append(line.strip())
    return sources


def judge_persona(lines, loss_type, exit_code, stdout):
    """(ok, one-line verdict, {loss type: cited claims}) for one persona answer."""
    problems = []
    if exit_code != 0:
        problems.append(f"wanted exit 0, got {exit_code}")
    if stdout.rstrip("\n").split("\n")[-1] != "Guardrail: NONE":
        problems.append('no "Guardrail: NONE"')

    sources = cited_sources(stdout)
    matches = [SOURCE_FILE_RE.fullmatch(uri.rsplit("/", 1)[-1]) for uri in sources]
    if not sources:
        problems.append("no cited source")
    if not all(matches):
        problems.append("a cited source is not a claim file")

    types = {n: claim_loss_type(n) for n in {m.upper() for m in CLAIM_NUMBER_RE.findall(stdout)}}
    unknown = sum(t is None for t in types.values())
    if unknown:
        problems.append(f"{unknown} claim number(s) with no claim file")
    outside = sum(t is not None and kb_tag.LINE_BY_LOSS_TYPE[t] not in lines for t in types.values())
    if outside:
        problems.append(f"{outside} claim number(s) outside the persona's lines")

    counts = dict.fromkeys(kb_tag.LINE_BY_LOSS_TYPE, 0)
    for match in matches:
        loss = types.get(match.group(1)) if match else None
        if loss:
            counts[loss] += 1
    expected = kb_tag.LINE_BY_LOSS_TYPE[loss_type] in lines
    if expected and not counts[loss_type]:
        problems.append(f"no cited {loss_type} claim")
    if not expected and counts[loss_type]:
        problems.append(f"cited a {loss_type} claim, which the persona must not see")

    verdict = "as expected" if not problems else "NOT as expected: " + "; ".join(problems)
    return not problems, verdict, counts


def capture_persona(persona, suffix, topic, question, loss_type, env, runner=subprocess.run):
    """Run one topic question as one persona. KB_QUERY_ROLE_ARN in `env` is the supervisor role."""
    role_arn = env["KB_QUERY_ROLE_ARN"] + suffix
    lines = kb_query.persona_lines(role_arn)
    proc = run_kb(question, dict(env, KB_QUERY_ROLE_ARN=role_arn), runner)
    ok, verdict, counts = judge_persona(lines, loss_type, proc.returncode, proc.stdout)
    body = [
        f"kb_query persona capture: {topic} question as {persona}",
        f"question: {question}",
        f"persona: {persona}",
        f"lines: {', '.join(lines)}",
        f"expected {loss_type} among the cited claims: "
        + ("yes" if kb_tag.LINE_BY_LOSS_TYPE[loss_type] in lines else "none"),
        f"exit status: {proc.returncode}",
        f"verdict: {verdict}",
        "cited claims by loss type: " + ", ".join(f"{t} {n}" for t, n in counts.items()),
        "",
    ] + output_tail(proc)
    return "\n".join(body), ok, ("" if ok else verdict)


# ------------------------------------------------------- step 3: Logs Insights

# Dotted paths in the Bedrock invocation log record, confirmed against one real entry
# (in memory) before the query relies on them. accountId and the input/output body
# fields are deliberately absent.
FIELD_PATHS = {
    "timestamp": str,
    "operation": str,
    "identity.arn": str,
    "output.outputBodyJson.stopReason": str,
    "input.inputTokenCount": int,
    "output.outputTokenCount": int,
}
RESULT_FIELDS = ("event_time", "operation", "caller", "stop_reason", "input_tokens", "output_tokens")
ROW_LIMIT = 100  # at least 50; a result that reaches it is reported as truncated, never silently cut
# Rows this run must add, keyed by what each query role adds to the supervisor role's name.
EXPECTED_ROWS = {"": len(CASES) + len(TOPICS), "-property": len(TOPICS), "-auto": len(TOPICS)}
LOOKBACK_SECONDS = 60     # query window starts this long before the script started
RETRY_SECONDS = 90        # keep retrying until the expected rows appear, up to this long
RETRY_WAIT = 15
START_SLACK_SECONDS = 5   # clock-skew allowance when deciding a row belongs to this run


def role_name_from_arn(role_arn):
    m = re.search(r":role/(?:[^/]+/)*([\w+=,.@-]+)$", role_arn or "")
    if not m:
        raise ValueError("KB_QUERY_ROLE_ARN is not a role ARN")
    return m.group(1)


def build_query(role_name):
    """Rows of the three query roles; role_name is the supervisor role."""
    roles = "|".join(re.escape(role_name + suffix) for suffix in EXPECTED_ROWS)
    return (
        f"filter identity.arn like /assumed-role\\/({roles})\\//\n"
        "| parse identity.arn /assumed-role\\/(?<caller_name>[^\\/]+\\/[^\\/]+)$/\n"
        "| sort @timestamp desc\n"
        f"| limit {ROW_LIMIT}\n"
        "| fields @timestamp as event_time, operation, caller_name as caller, "
        "output.outputBodyJson.stopReason as stop_reason, "
        "input.inputTokenCount as input_tokens, output.outputTokenCount as output_tokens"
    )


def _get_path(obj, dotted):
    for part in dotted.split("."):
        if not isinstance(obj, dict) or part not in obj:
            return False, None
        obj = obj[part]
    return True, obj


def confirm_fields(logs, group, role_name, now=None):
    """Check FIELD_PATHS against one real Converse entry from the kb-query caller.

    The entry is parsed in memory and discarded. Returns {path: type name}; raises
    RuntimeError naming only the missing or mistyped paths (never a value).
    """
    now = now or time.time()
    pattern = f'{{ ($.operation = "Converse") && ($.identity.arn = "*assumed-role/{role_name}/*") }}'
    kwargs = dict(logGroupName=group, filterPattern=pattern, limit=5,
                  startTime=int((now - 7 * 86400) * 1000))
    entry = None
    for _ in range(30):
        page = logs.filter_log_events(**kwargs)
        if page.get("events"):
            entry = json.loads(page["events"][0]["message"])
            break
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    if entry is None:
        raise RuntimeError("no Converse entry for the kb-query caller found in the last 7 days")
    found, problems = {}, []
    for path, typ in FIELD_PATHS.items():
        present, value = _get_path(entry, path)
        if not present:
            problems.append(f"{path}: missing")
        elif not isinstance(value, typ) or isinstance(value, bool):
            problems.append(f"{path}: expected {typ.__name__}, got {type(value).__name__}")
        else:
            found[path] = typ.__name__
    if problems:
        raise RuntimeError("field check failed: " + "; ".join(problems))
    return found


def run_insights(logs, group, query, start, end, poll=2.0, timeout=120):
    qid = logs.start_query(logGroupName=group, startTime=start, endTime=end,
                           queryString=query, limit=ROW_LIMIT)["queryId"]
    deadline = time.time() + timeout
    while True:
        resp = logs.get_query_results(queryId=qid)
        status = resp["status"]
        if status == "Complete":
            return resp["results"]
        if status in ("Failed", "Cancelled", "Timeout", "Unknown"):
            raise RuntimeError(f"Logs Insights query ended with status {status}")
        if time.time() > deadline:
            raise RuntimeError("Logs Insights query did not finish in time")
        time.sleep(poll)


def rows_from_results(results):
    """Keep only RESULT_FIELDS; @ptr and anything unexpected is dropped."""
    rows = []
    for record in results:
        d = {c["field"]: c.get("value", "") for c in record}
        rows.append({k: d.get(k, "") for k in RESULT_FIELDS})
    return rows


def parse_event_time(value):
    return datetime.datetime.strptime(value[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)


def render_rows(rows):
    widths = {k: max(len(k), *(len(r[k]) for r in rows)) if rows else len(k) for k in RESULT_FIELDS}
    out = ["  ".join(k.ljust(widths[k]) for k in RESULT_FIELDS)]
    out += ["  ".join(r[k].ljust(widths[k]) for k in RESULT_FIELDS) for r in rows]
    return "\n".join(out)


def capture_logs(logs, group, role_name, started_at, retry_seconds=RETRY_SECONDS, wait=RETRY_WAIT,
                 sleep=time.sleep, clock=time.monotonic):
    """Confirm fields, then query (window: started_at - 60 s to now) until this run's rows appear.

    role_name is the supervisor role. Retries until `retry_seconds` have passed. Returns
    (text, ok, message). ok means every query role has at least its EXPECTED_ROWS rows newer
    than the script start and the result was not truncated; otherwise message says what was
    found.
    """
    confirmed = confirm_fields(logs, group, role_name)
    query = build_query(role_name)
    window_start = int(started_at) - LOOKBACK_SECONDS
    cutoff = datetime.datetime.fromtimestamp(started_at - START_SLACK_SECONDS, tz=datetime.timezone.utc)
    deadline = clock() + retry_seconds
    attempt = 0
    while True:
        attempt += 1
        results = run_insights(logs, group, query, window_start, int(time.time()) + 60)
        rows = rows_from_results(results)
        callers = [r["caller"].split("/")[0] for r in rows
                   if r["event_time"] and parse_event_time(r["event_time"]) >= cutoff]
        found = {role_name + suffix: callers.count(role_name + suffix) for suffix in EXPECTED_ROWS}
        enough = all(found[role_name + suffix] >= need for suffix, need in EXPECTED_ROWS.items())
        truncated = len(rows) >= ROW_LIMIT
        if enough and not truncated:
            break
        remaining = deadline - clock()
        if truncated or remaining <= 0:
            break
        sleep(min(wait, remaining))
    ok = enough and not truncated
    per_role = [(role_name + suffix, found[role_name + suffix], need) for suffix, need in EXPECTED_ROWS.items()]
    if ok:
        message = ""
    elif truncated:
        message = (f"Logs Insights result reached the row limit ({ROW_LIMIT}); "
                   "rows may be missing, so the expected rows cannot be confirmed")
    else:
        message = (f"too few rows from this run's kb_query calls within {retry_seconds} s "
                   f"(after {attempt} attempt(s)): "
                   + ", ".join(f"{name} {n} of {need}" for name, n, need in per_role))
    text = "\n".join([
        "Logs Insights capture: Bedrock invocation log, the three query roles only",
        "fields selected: " + ", ".join(RESULT_FIELDS) + " (no accountId, no prompt or response bodies)",
        "field names confirmed against one real kb-query entry: "
        + ", ".join(f"{p} ({t})" for p, t in confirmed.items()),
        f"window: from {LOOKBACK_SECONDS} s before this run started, until now",
        "",
        "query:",
        query,
        "",
        f"attempts: {attempt}",
        f"row count: {len(rows)} (limit {ROW_LIMIT})",
        "rows from this run's kb_query calls, per role:",
        *[f"  {name}: {n} (expected at least {need})" for name, n, need in per_role],
        f"result: {'OK' if ok else 'FAILED: ' + message}",
        "",
        render_rows(rows),
    ])
    return text, ok, message


# ------------------------------------------------------------------------ driver

RUN_FOLDER_FORMAT = "%Y%m%dT%H%M%SZ"  # UTC; no run of 12 or more digits


def new_run_dir(root=None, now=None):
    """Create captures/redacted/<UTC timestamp>/ ; refuses to reuse an existing folder."""
    root = root or REDACTED_ROOT
    now = now or datetime.datetime.now(datetime.timezone.utc)
    run_dir = root / now.strftime(RUN_FOLDER_FORMAT)
    run_dir.mkdir(parents=True, exist_ok=False)
    return run_dir


def write_capture(directory, name, text):
    """Redact the full text, add a redaction-count footer, write into `directory`."""
    redacted, counts = redact(text)
    footer = "\n\n[redactions applied: " + ", ".join(f"{k} {v}" for k, v in counts.items()) + "]\n"
    Path(directory).mkdir(parents=True, exist_ok=True)
    (Path(directory) / name).write_text(redacted + footer, encoding="utf-8")
    return counts


def step(directory, name, fn, results):
    """Run one capture. fn returns (text, ok) or (text, ok, message).

    A failure becomes the file's content (redacted) and a failed step.
    """
    try:
        text, ok, *rest = fn()
        message = rest[0] if rest else ""
    except Exception as exc:  # class and message only; never a traceback with values
        text, ok = f"STEP FAILED: {type(exc).__name__}: {exc}", False
        message = f"{type(exc).__name__}: {exc}"
    counts = write_capture(directory, name, text)
    results.append((name, ok, counts, message))


def display_path(path):
    try:
        return str(Path(path).relative_to(REPO))
    except ValueError:
        return str(path)


def summary_lines(run_dir, results, hits, files):
    lines = [f"run folder: {display_path(run_dir)}", "captures written:"]
    for name, ok, counts, message in results:
        status = "ok" if ok else "PROBLEM" + (f": {message}" if message else "")
        lines.append(f"  {name}: {status}; redactions " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    lines.append(f"scan: {files} file(s) under {display_path(REDACTED_ROOT)} (all runs) checked for "
                 "12-digit runs, ARN strings and email addresses")
    if files == 0:
        lines.append("scan: FAIL, no files to scan")
    for rel, lineno, category in hits:
        lines.append(f"scan: HIT {category} in {rel} line {lineno}")
    if not hits and files:
        lines.append("scan: clean, 0 hits")
    return lines


def finish(results, run_dir, root=None, out=print):
    """Scan the whole redacted tree, print the summary, return the exit status."""
    root = root or REDACTED_ROOT
    hits, files = scan_dir(root)
    out(redact("\n".join(summary_lines(run_dir, results, hits, files)))[0])
    if hits or files == 0:
        return EXIT_SCAN_HIT
    return EXIT_OK if all(r[1] for r in results) else EXIT_STEP


def run_captures(args, env, run_dir, started):
    """The three capture steps; the only place AWS clients are created."""
    import boto3  # late, so the redaction and scan helpers import without it

    session = guard_session(boto3.Session(region_name=REGION))
    macie, logs = session.client("macie2"), session.client("logs")
    analyzer = _load_analyzer()
    results = []
    for n, job in ((1, args.job1), (2, args.job2)):
        step(run_dir, f"01-macie-job{n}.txt",
             lambda n=n, job=job: (capture_macie(macie, job, f"job {n}", analyzer), True), results)
    for slug, question, expect, description, recorded in CASES:
        step(run_dir, f"02-kb-{slug}.txt",
             lambda q=question, e=expect, d=description, r=recorded: capture_kb(q, e, d, r, env), results)
    for topic, question, loss_type in TOPICS:
        for persona, suffix in PERSONAS:
            step(run_dir, f"02-kb-{topic}-{persona}.txt",
                 lambda p=persona, x=suffix, t=topic, q=question, v=loss_type: capture_persona(p, x, t, q, v, env),
                 results)
    step(run_dir, "03-logs-insights-kb-query.txt",
         lambda: capture_logs(logs, args.log_group, role_name_from_arn(env.get("KB_QUERY_ROLE_ARN")), started),
         results)
    return results


def preflight(env):
    """Why the run must stop before any AWS call, or None."""
    try:
        name = role_name_from_arn(env.get("KB_QUERY_ROLE_ARN"))
    except ValueError as exc:
        return str(exc)
    if not name.endswith(SUPERVISOR_SUFFIX):
        return f"KB_QUERY_ROLE_ARN must name the supervisor role, ending in {SUPERVISOR_SUFFIX}"
    if not any(DATA_OUT.glob("CLM-*.json")):
        return "data/out is missing; run python data/generate.py first"
    return None


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--job1", required=True, help="Macie classification job 1 ID")
    p.add_argument("--job2", required=True, help="Macie classification job 2 ID")
    p.add_argument("--log-group", default=DEFAULT_LOG_GROUP)
    return p


def main(argv=None, env=None, captures=None):
    args = build_parser().parse_args(argv)
    env = dict(os.environ if env is None else env)
    env["AWS_REGION"] = REGION
    if captures is None:  # a real run
        problem = preflight(env)
        if problem:
            print(f"stopped before any AWS call: {problem}")
            return EXIT_STEP
    started = time.time()
    run_dir = new_run_dir()
    results = (captures or run_captures)(args, env, run_dir, started)
    return finish(results, run_dir)


if __name__ == "__main__":
    sys.exit(main())
