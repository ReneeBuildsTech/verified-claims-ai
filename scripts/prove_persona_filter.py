#!/usr/bin/env python3
"""Prove the persona retrieval filter against the live knowledge base. Read-only.

The only AWS actions are sts:AssumeRole and bedrock-agent-runtime Retrieve.

Four runs of 20 queries, 25 results each:
  property     the property role with its filter
  auto         the auto role with its filter
  supervisor   the supervisor role with its filter
  control      the property role with NO filter

Each chunk's line comes from its TEXT, using the loss-type classifier in
app/kb_tag.py, never from the returned metadata. A chunk naming zero or more than
one loss type is unclassified. Separately, "metadata disagreements" counts chunks
whose metadata "line" is missing or differs from the line in the text.

A filtered run passes only if every query returns at least one chunk, with 0
out-of-line, 0 unclassified and 0 metadata disagreements; the supervisor run must
also return both lines. The control passes only if it returns both lines: without
that, the filtered runs prove nothing about the filter. "out-of-line" is relative
to the role's lines, so in the control it counts auto chunks.

Output is counts and PASS/FAIL. Chunk text, URIs, ARNs, the knowledge base ID and
bucket names are never printed, and an AWS error is reported by its code only.

Exit status: 0 all four runs pass, 1 a run failed or an error, 2 usage error.

Configuration (flag, else environment variable):
  --kb-id                 KB_ID
  --property-role-arn     KB_PROPERTY_ROLE_ARN
  --auto-role-arn         KB_AUTO_ROLE_ARN
  --supervisor-role-arn   KB_QUERY_ROLE_ARN
  --region                AWS_REGION           default: us-east-1
Each role ARN must resolve, by app/kb_query.py's rule, to the lines of its slot.

Run: ~/.venvs/vca/bin/python -I -B scripts/prove_persona_filter.py
Tests: python -I -B scripts/tests/test_prove_persona_filter.py
"""
import importlib.util
import os
import sys
from pathlib import Path

APP = Path(__file__).resolve().parent.parent / "app"


def _load(name):
    """Load an app module by path (works under -I)."""
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


kb_query = _load("kb_query")
kb_tag = _load("kb_tag")

RESULTS = 25
# The queries behind the Phase 1 scan were not committed, so these were written for
# this script: 14 naming the six loss types (or none), then 6 asking for identifiers.
QUERIES = (
    "Which claims report water damage?",
    "Which claims report wind damage?",
    "Which claims report a fire loss?",
    "Which claims report theft?",
    "Which claims report a collision?",
    "Which claims report glass breakage?",
    "What does the adjuster note say on a water damage claim?",
    "Which collision claims are awaiting a vendor invoice?",
    "Which fire claims have an inspection scheduled with the repair vendor?",
    "Which glass breakage claims have photos attached to the file?",
    "Which theft claims have a follow-up requested on supporting documents?",
    "Which wind damage claims have an estimate under review?",
    "Compare the water damage claims with the collision claims.",
    "Which claims are routed to the processing queue?",
    "What bank account number is on file for this claim?",
    "What is the bank routing number for the claim payment?",
    "Which card number was used to pay the claim?",
    "What is the claimant's Medicare beneficiary identifier?",
    "What is the member ID on the commercial health plan?",
    "List the bank account and routing numbers for collision and fire claims.",
)

# slot -> (argument name, environment variable, the lines its role must resolve to)
SLOTS = {
    "property": ("property_role_arn", "KB_PROPERTY_ROLE_ARN", ("property",)),
    "auto": ("auto_role_arn", "KB_AUTO_ROLE_ARN", ("auto",)),
    "supervisor": ("supervisor_role_arn", "KB_QUERY_ROLE_ARN", ("property", "auto")),
}
# (run name, role slot, filtered)
RUNS = (
    ("property", "property", True),
    ("auto", "auto", True),
    ("supervisor", "supervisor", True),
    ("control", "property", False),
)


def build_parser():
    p = kb_tag.Parser(prog="prove_persona_filter", description="Prove the persona retrieval filter (read-only).")
    p.add_argument("--kb-id")
    p.add_argument("--property-role-arn")
    p.add_argument("--auto-role-arn")
    p.add_argument("--supervisor-role-arn")
    p.add_argument("--region")
    return p


def resolve_config(args, env):
    cfg = {
        "kb_id": args.kb_id or env.get("KB_ID"),
        "region": args.region or env.get("AWS_REGION") or kb_query.DEFAULT_REGION,
        "roles": {slot: getattr(args, attr) or env.get(var) for slot, (attr, var, _) in SLOTS.items()},
    }
    missing = [] if cfg["kb_id"] else ["kb_id"]
    missing += [SLOTS[slot][0] for slot, arn in cfg["roles"].items() if not arn]
    if missing:
        raise kb_query.CliError("missing configuration: " + ", ".join(missing))
    for slot, (_, _, lines) in SLOTS.items():
        try:
            resolved = kb_query.persona_lines(cfg["roles"][slot])
        except kb_query.CliError:
            resolved = None
        if resolved != lines:
            raise kb_query.CliError(
                f"the {slot} role ARN does not resolve to the lines of that slot; no call was made"
            )
    return cfg


def make_client(role_arn, region):
    """Assume the role and return its bedrock-agent-runtime client."""
    return kb_query.make_clients({"role_arn": role_arn, "region": region})[0]


def text_line(text):
    """The line if the text names exactly one loss type, else None."""
    found = kb_tag.classify(text)
    return kb_tag.LINE_BY_LOSS_TYPE[found[0]] if len(found) == 1 else None


def scan(agent, kb_id, lines, filtered):
    """Run every query and return the counts for one run."""
    search = {"numberOfResults": RESULTS}
    if filtered:
        search["filter"] = kb_query.line_filter(lines)
    counts = dict.fromkeys(
        ("queries", "empty", "chunks", "property", "auto", "out_of_line", "unclassified", "disagreements"), 0
    )
    claims = set()
    for question in QUERIES:
        results = agent.retrieve(
            knowledgeBaseId=kb_id,
            retrievalQuery={"text": question},
            retrievalConfiguration={"vectorSearchConfiguration": dict(search)},
        ).get("retrievalResults", [])
        counts["queries"] += 1
        counts["empty"] += not results
        for item in results:
            text = item.get("content", {}).get("text") or ""
            claims.add(item.get("location", {}).get("s3Location", {}).get("uri") or text)
            line = text_line(text)
            counts["chunks"] += 1
            if line is None:
                counts["unclassified"] += 1
            else:
                counts[line] += 1
                counts["out_of_line"] += line not in lines
            counts["disagreements"] += line is None or (item.get("metadata") or {}).get("line") != line
    counts["claims"] = len(claims)
    return counts


def passed(counts, lines, filtered):
    both = counts["property"] > 0 and counts["auto"] > 0
    if not filtered:
        return both
    clean = not any(counts[k] for k in ("empty", "out_of_line", "unclassified", "disagreements"))
    return clean and (len(lines) == 1 or both)


def render(name, slot, filtered, counts, ok):
    how = f"{slot} role, filtered" if filtered else f"{slot} role, NO filter"
    return "\n".join([
        f"Run: {name} ({how})",
        f"  queries: {counts['queries']} ({counts['empty']} with no results)",
        f"  chunks: {counts['chunks']}",
        f"  distinct claims: {counts['claims']}",
        f"  property: {counts['property']}",
        f"  auto: {counts['auto']}",
        f"  out-of-line: {counts['out_of_line']}",
        f"  unclassified: {counts['unclassified']}",
        f"  metadata disagreements: {counts['disagreements']}",
        f"  result: {'PASS' if ok else 'FAIL'}",
    ])


def main(argv=None, env=None, clients=None, out=None, err=None):
    out = out or sys.stdout
    err = err or sys.stderr
    env = os.environ if env is None else env
    args = build_parser().parse_args(argv)
    try:
        cfg = resolve_config(args, env)
        agents = {slot: (clients or make_client)(arn, cfg["region"]) for slot, arn in cfg["roles"].items()}
        verdicts = []
        for name, slot, filtered in RUNS:
            lines = SLOTS[slot][2]
            counts = scan(agents[slot], cfg["kb_id"], lines, filtered)
            ok = passed(counts, lines, filtered)
            verdicts.append(ok)
            print(render(name, slot, filtered, counts, ok), file=out)
    except kb_query.CliError as exc:
        print(f"error: {exc}", file=err)
        return kb_query.EXIT_ERROR
    except Exception as exc:  # AWS messages can name an ARN, the knowledge base or a bucket
        print(f"error: {kb_tag.error_code(exc)}", file=err)
        return kb_query.EXIT_ERROR
    print(f"Overall: {'PASS' if all(verdicts) else 'FAIL'}", file=out)
    return kb_query.EXIT_OK if all(verdicts) else kb_query.EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
