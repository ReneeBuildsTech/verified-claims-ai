#!/usr/bin/env python3
"""Ask the claims knowledge base a question: Retrieve, then Converse with the pinned guardrail.

Phase 2's API will wrap ask() / main(); nothing here is specific to a terminal except main().

Flow
  1. Assume the query role (supervisor or persona).
  2. Retrieve the top chunks for the question from the knowledge base, filtered to the
     lines of business that role may see.
  3. Converse with the generation model (a US inference profile), passing the chunks
     as the system prompt and the question as the user message, with the guardrail
     pinned to a NUMBERED version. DRAFT and non-numeric versions are refused.

Persona
  The name of the role in --role-arn decides which claims are retrieved:
    ...-kb-query-property   property claims
    ...-kb-query-auto       auto claims
    ...-kb-query            both (the supervisor)
  Any other role is refused before it is assumed. No flag or environment variable sets
  the lines. Every Retrieve call filters on the "line" metadata that app/kb_tag.py
  writes, so a claim without it is not returned.

  This application enforces the rule, IAM does not: each query role can call Retrieve
  directly without a filter and see every line.

Why not RetrieveAndGenerate: as the kb-query role it is denied (it calls
bedrock:GetInferenceProfile as the caller), and AWS documents that its internal
InvokeModel calls may not carry the guardrail, which the kb-query policy requires.

Output
  Answer: the answer, the cited S3 URIs, and "Guardrail: NONE".
    "Cited" means the S3 sources of the chunks given to the model; Converse does not
    produce citations of its own.
  Guardrail intervention: ONLY the block message and "Guardrail: INTERVENED".
    Retrieved chunks and any partial output are never printed.

Exit status: 0 answered, 1 error, 2 usage error (argparse), 3 guardrail intervened.

Known limits
  * Retrieve is not guardrailed. The guardrail evaluates the question (user message)
    and the generated answer; the retrieved chunks sit in the system prompt and are
    not assessed on input. The cleared bucket is what keeps sensitive values out.
  * Guardrail topic 1 (bulk identifier extraction) applies to the OUTPUT as well as
    the input (the provider cannot make it input-only). An answer that lists roughly
    10 claim numbers can be blocked; 3 are not. The default --results is 5; raising
    it makes a block more likely.
  * The guardrail's blocked-input and blocked-output messages are fixed strings and
    do not echo the question.

Configuration (flag, else environment variable; no account-specific defaults):
  --kb-id            KB_ID
  --guardrail-id     GUARDRAIL_ID
  --guardrail-version GUARDRAIL_VERSION   numeric only
  --role-arn         KB_QUERY_ROLE_ARN
  --model-id         MODEL_ID             default: the Haiku 4.5 US inference profile
  --region           AWS_REGION           default: us-east-1

boto3 and the standard library only. Tests: python -I -B app/tests/test_kb_query.py
"""
import argparse
import os
import re
import sys

DEFAULT_MODEL_ID = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
DEFAULT_REGION = "us-east-1"
DEFAULT_RESULTS = 5
DEFAULT_MAX_TOKENS = 1024

EXIT_OK, EXIT_ERROR, EXIT_INTERVENED = 0, 1, 3

SYSTEM_PROMPT = (
    "Answer only from the claim records below and cite claim numbers where relevant. "
    "If the records do not contain the answer, say so.\n\n"
)
NO_RECORDS = "No matching claim records were found."

LINES = ("property", "auto")
# Role-name suffix to the lines that role may retrieve.
PERSONA_LINES = {
    "-kb-query-property": ("property",),
    "-kb-query-auto": ("auto",),
    "-kb-query": LINES,
}


class CliError(Exception):
    """A configuration or input problem reported as a one-line error."""


def build_parser():
    p = argparse.ArgumentParser(prog="kb_query", description="Ask the claims knowledge base a question.")
    p.add_argument("question", nargs="+", help="the question (several words are joined)")
    p.add_argument("--results", type=int, default=DEFAULT_RESULTS,
                   help=f"chunks to retrieve, 1-100 (default {DEFAULT_RESULTS}); more chunks make a topic 1 output block more likely")
    p.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS, help=f"answer token cap (default {DEFAULT_MAX_TOKENS})")
    p.add_argument("--kb-id")
    p.add_argument("--guardrail-id")
    p.add_argument("--guardrail-version")
    p.add_argument("--role-arn")
    p.add_argument("--model-id")
    p.add_argument("--region")
    return p


def persona_lines(role_arn):
    """The lines of business for a query role, decided by the role name alone."""
    _, found, path = role_arn.partition(":role/")
    name = path.split("/")[-1]
    for suffix, lines in PERSONA_LINES.items():
        if found and name.endswith(suffix):
            return lines
    raise CliError("the role is not a query role: its name must end in " + ", ".join(PERSONA_LINES))


def resolve_config(args, env):
    cfg = {
        "kb_id": args.kb_id or env.get("KB_ID"),
        "guardrail_id": args.guardrail_id or env.get("GUARDRAIL_ID"),
        "guardrail_version": args.guardrail_version or env.get("GUARDRAIL_VERSION"),
        "role_arn": args.role_arn or env.get("KB_QUERY_ROLE_ARN"),
        "model_id": args.model_id or env.get("MODEL_ID") or DEFAULT_MODEL_ID,
        "region": args.region or env.get("AWS_REGION") or DEFAULT_REGION,
        "results": args.results,
        "max_tokens": args.max_tokens,
        "question": " ".join(args.question).strip(),
    }
    missing = [k for k in ("kb_id", "guardrail_id", "guardrail_version", "role_arn") if not cfg[k]]
    if missing:
        raise CliError("missing configuration: " + ", ".join(missing))
    cfg["lines"] = persona_lines(cfg["role_arn"])
    if not re.fullmatch(r"[0-9]+", cfg["guardrail_version"]):
        raise CliError("guardrail version must be a number; DRAFT is not allowed")
    if not 1 <= cfg["results"] <= 100:
        raise CliError("--results must be between 1 and 100")
    if cfg["max_tokens"] < 1:
        raise CliError("--max-tokens must be at least 1")
    if not cfg["question"]:
        raise CliError("the question is empty")
    return cfg


def make_clients(cfg):
    """Assume the query role and return (agent_runtime, bedrock_runtime) clients."""
    import boto3

    creds = boto3.client("sts", region_name=cfg["region"]).assume_role(
        RoleArn=cfg["role_arn"], RoleSessionName="kb-query-cli", DurationSeconds=3600
    )["Credentials"]
    session = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=cfg["region"],
    )
    return session.client("bedrock-agent-runtime"), session.client("bedrock-runtime")


def retrieved_chunks(response):
    """[(text, s3_uri_or_None)] from a Retrieve response, skipping results without text."""
    out = []
    for item in response.get("retrievalResults", []):
        text = item.get("content", {}).get("text")
        if text:
            out.append((text, item.get("location", {}).get("s3Location", {}).get("uri")))
    return out


def line_filter(lines):
    """The Retrieve metadata filter for these lines; CliError rather than an unfiltered call."""
    if not isinstance(lines, (tuple, list)) or not lines or any(line not in LINES for line in lines):
        raise CliError("retrieval lines are missing or invalid")
    equals = [{"equals": {"key": "line", "value": line}} for line in LINES if line in lines]
    return equals[0] if len(equals) == 1 else {"orAll": equals}


def ask(cfg, agent, runtime):
    """Return {"intervened": bool, "text": str, "uris": [str], "stop_reason": str|None}."""
    metadata_filter = line_filter(cfg.get("lines"))
    retrieved = agent.retrieve(
        knowledgeBaseId=cfg["kb_id"],
        retrievalQuery={"text": cfg["question"]},
        retrievalConfiguration={
            "vectorSearchConfiguration": {"numberOfResults": cfg["results"], "filter": metadata_filter}
        },
    )
    chunks = retrieved_chunks(retrieved)
    if not chunks:
        return {"intervened": False, "text": NO_RECORDS, "uris": [], "stop_reason": None}

    context = SYSTEM_PROMPT + "\n\n".join(text for text, _ in chunks)
    response = runtime.converse(
        modelId=cfg["model_id"],
        system=[{"text": context}],
        messages=[{"role": "user", "content": [{"text": cfg["question"]}]}],
        inferenceConfig={"maxTokens": cfg["max_tokens"], "temperature": 0},
        guardrailConfig={
            "guardrailIdentifier": cfg["guardrail_id"],
            "guardrailVersion": cfg["guardrail_version"],
            "trace": "disabled",
        },
    )
    stop = response.get("stopReason")
    blocks = response["output"]["message"]["content"]
    if stop == "guardrail_intervened":
        # Only the guardrail's own block message (the first block) leaves this
        # function: no retrieved chunks, no other content.
        return {"intervened": True, "text": blocks[0].get("text", "") if blocks else "", "uris": [], "stop_reason": stop}

    text = "".join(block.get("text", "") for block in blocks)
    uris = []
    for _, uri in chunks:
        if uri and uri not in uris:
            uris.append(uri)
    return {"intervened": False, "text": text, "uris": uris, "stop_reason": stop}


def render(result):
    if result["intervened"]:
        return f"{result['text']}\nGuardrail: INTERVENED"
    lines = [result["text"], ""]
    if result["uris"]:
        lines.append("Cited sources:")
        lines += [f"  {u}" for u in result["uris"]]
    if result["stop_reason"] == "max_tokens":
        lines.append("Note: the answer was cut off at the token limit (raise --max-tokens).")
    lines.append("Guardrail: NONE")
    return "\n".join(lines)


def main(argv=None, env=None, clients=None, out=None, err=None):
    out = out or sys.stdout
    err = err or sys.stderr
    env = os.environ if env is None else env
    args = build_parser().parse_args(argv)
    try:
        cfg = resolve_config(args, env)
        agent, runtime = clients(cfg) if clients else make_clients(cfg)
        result = ask(cfg, agent, runtime)
    except CliError as exc:
        print(f"error: {exc}", file=err)
        return EXIT_ERROR
    except Exception as exc:  # botocore ClientError and friends: one line, no stdout
        response = getattr(exc, "response", None)
        if response and "Error" in response:
            print(f"error: {response['Error'].get('Code')}: {response['Error'].get('Message')}", file=err)
        else:
            print(f"error: {type(exc).__name__}: {exc}", file=err)
        return EXIT_ERROR
    print(render(result), file=out)
    return EXIT_INTERVENED if result["intervened"] else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
