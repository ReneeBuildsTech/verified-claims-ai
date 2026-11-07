# verified-claims-ai

A synthetic-data AWS project. 500 generated insurance claims go into a raw bucket, Amazon Macie screens them, and only
objects Macie did not flag are copied to a cleared bucket. A Bedrock knowledge base is built from the cleared bucket
alone, and a command-line tool (`app/kb_query.py`) answers questions with Retrieve and Converse under a pinned
guardrail version.

**All data is synthetic.** `data/generate.py` creates it; 300 claims carry planted card, bank account, routing number,
Medicare ID and commercial member ID fields, and 200 are clean. The generated files and their manifest are gitignored.

**Phase 1** is what `stacks/ai` and the scripts, tests and documents around it contain: the Macie screening and copy
gate, the knowledge base, the guardrail, the query CLI, optional invocation logging, and the evidence for each in
`docs/evidence/`. The repo also holds Terraform for `stacks/foundation`, `stacks/app` and `stacks/gcp`; this README
does not describe them.

## Flow

```mermaid
flowchart TD
    gen["data/generate.py<br/>500 synthetic claims, local files"] -.->|"populated outside this repo's scripts"| raw[("Raw bucket")]
    raw --> job["Macie classification job<br/>run_macie_job, managed ALL + 2 custom identifiers"]
    job --> results[("Results bucket")]
    job --> logs["CloudWatch Logs<br/>Macie job-event log group"]
    logs -->|"subscription filter: JOB_COMPLETED"| fn["Lambda raw-to-cleared<br/>guards, then copy if copy_enabled"]
    results --> fn
    raw --> fn
    fn -->|"unflagged objects only"| cleared[("Cleared bucket")]
    cleared -->|"ingestion job, kb-ingest role"| kb["Knowledge base<br/>Titan Text Embeddings V2, chunking NONE<br/>S3 Vectors index"]
    cli["app/kb_query.py, kb-query role"] -->|"question"| ret["Retrieve"]
    ret --> kb
    kb -->|"chunks"| conv["Converse, Haiku 4.5 profile<br/>pinned numbered guardrail"]
    conv --> ans["Answer with cited sources,<br/>or the block message"]
```

The Lambda also checks the Macie findings API and the job ID registered in SSM before it copies anything. Nothing in
the Terraform starts the knowledge base ingestion job; a person with the kb-ingest role does.

## Macie: two jobs over the raw bucket

| | Job 1: managed identifiers only | Job 2: managed plus custom |
|---|---:|---:|
| Planted-sensitive objects flagged | 277 of 300 | 300 of 300 |
| Planted-sensitive objects missed | 23 | 0 |
| Clean objects flagged | 0 of 200 | 0 of 200 |

Managed identifiers have no detector for routing numbers or commercial member IDs, so job 1 missed the 23 objects that
held only those. Job 2 adds two custom identifiers. Details and per-type tables:
`docs/evidence/phase1-macie-detection.md`.

## Opt-in switches

All four are variables in `stacks/ai/variables.tf`. The backend bucket name is supplied at init time (see
`stacks/ai/backend.tf`); the principal variables the stack requires are set in local-only variable files, which are
gitignored.

```
terraform -chdir=stacks/ai init -backend-config="bucket=$STATE_BUCKET"
terraform -chdir=stacks/ai apply -var="run_macie_job=true"
terraform -chdir=stacks/ai apply -var="copy_enabled=true"
terraform -chdir=stacks/ai apply -var="enable_invocation_logging=true"
terraform -chdir=stacks/ai apply -var="bedrock_model_id=$PROFILE_ID"
```

`STATE_BUCKET` is the state bucket created by `stacks/foundation`; `PROFILE_ID` is a US inference profile ID.

| Variable | Default | Recorded cost or risk |
|---|---|---|
| `run_macie_job` | `false` | Starts one one-time Macie job over the raw bucket through `scripts/macie_job.sh` (100% sampling, selector ALL). Leave false until the raw bucket is populated. Setting it back to false cancels a still-active job. |
| `copy_enabled` | `false` | False is a dry run: every guard runs and the counts are logged, but nothing is copied. Set true only after the result field paths are validated against real Macie output. A copy is exposed to the scan-to-copy gap (ADR 0003). |
| `enable_invocation_logging` | `false` | Creates a log group (14-day retention), a delivery role and the account-wide Bedrock logging configuration for the Region. `scripts/check_bedrock_logging.sh` fails the apply if a configuration already exists. The log holds unmasked text (ADR 0007). |
| `bedrock_model_id` | Haiku 4.5 US inference profile | The `kb-query` policy follows the profile. The CLI default is a separate constant (`DEFAULT_MODEL_ID` in `app/kb_query.py`), so change both, or pass `--model-id` or `MODEL_ID` per run. Haiku 5.5 is blocked at the account level (ADR 0006). |

The repo records no dollar figure for any of these.

To ask a question, the CLI reads `KB_ID`, `GUARDRAIL_ID`, `GUARDRAIL_VERSION` (numeric only; DRAFT is refused) and
`KB_QUERY_ROLE_ARN`, or the matching `--kb-id`, `--guardrail-id`, `--guardrail-version` and `--role-arn` flags. It exits
0 when it answers, 1 on error and 3 when the guardrail intervenes.

```
python -I -B app/kb_query.py "What does the adjuster note say on one claim?"
```

## Offline tests

None of these call AWS. Run them from the repo root:

```
python -I -B app/tests/test_kb_query.py                    # 20 tests
python -I -B scripts/tests/test_guardrail_patterns.py      # 9 tests; the sweep needs data/generate.py output
python -I -B scripts/tests/test_analyze_findings.py        # 24 tests
python -I -B scripts/tests/test_prove_custom_identifiers.py  # 4 tests
python -I -B scripts/tests/test_phase1_capture.py          # 49 tests; 2 skip without boto3
bash scripts/tests/test_macie_job.sh                       # needs python3 with jmespath
cd stacks/ai/lambda && python -B -m unittest test_macie_counts test_handler   # test_handler needs boto3
```

`-I` ignores user site-packages, so boto3 is visible to those runs only if it is installed in the interpreter's own
environment, such as a virtualenv. Generate local data first with `pip install -r data/requirements.txt` and
`python data/generate.py`.

## Limitations

- The digit-run guardrail pattern blocks any run of 9 or more digits and is evaded by separators and non-ASCII digits:
  [ADR 0002](docs/adr/0002-guardrail-design-and-limits.md).
- Guardrail input tags can skip input-side checks, and enforcement of the pinned guardrail is an implicit deny only:
  [ADR 0001](docs/adr/0001-retrieve-plus-converse.md).
- The scan-to-copy gap: the copy pins no object version or ETag, so an object overwritten between scan and copy would be
  copied unscanned: [ADR 0003](docs/adr/0003-macie-scan-gate.md).
- In this deployment one IAM user is trusted to assume both human roles, so the role split limits what a session can do,
  not who can do it: [ADR 0004](docs/adr/0004-role-split.md).
- With invocation logging on, the log holds unmasked prompt and response text and, in the one entry checked, the input
  text of an embedding call: [ADR 0007](docs/adr/0007-invocation-logging.md).
- Every guardrail and answer measurement was taken with Haiku 4.5 and may not carry over to another model:
  [ADR 0006](docs/adr/0006-model-choice.md).

## More

- [`docs/adr/`](docs/adr/): architecture decision records, with an index.
- [`docs/evidence/`](docs/evidence/): counts and statuses measured in Phase 1.
