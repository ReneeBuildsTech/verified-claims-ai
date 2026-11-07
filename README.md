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
`stacks/ai/backend.tf`); `STATE_BUCKET` below is the state bucket created by `stacks/foundation`. The principal
variables the stack requires are set in local-only variable files.

Terraform does not remember `-var` values between applies. Every apply must carry all non-default values, or the
omitted switches go back to their defaults. Two of those changes act on live resources: returning `run_macie_job` to
false cancels a still-active Macie job, and returning `enable_invocation_logging` to false removes the log group, the
delivery role and the logging configuration.

Keep the switches in a gitignored variable file, and change one line at a time. `.gitignore` ignores `*.tfvars` and
`*.tfvars.json`, so a file such as `stacks/ai/switches.tfvars` is not committed. Example, with every switch at its
default:

```
run_macie_job             = false  # true starts the one-time Macie job
copy_enabled              = false  # true lets the Lambda copy unflagged objects
enable_invocation_logging = false  # true writes the account-wide Bedrock logging setting
bedrock_model_id          = "us.anthropic.claude-haiku-4-5-20251001-v1:0"  # the default profile
```

```
terraform -chdir=stacks/ai init -backend-config="bucket=$STATE_BUCKET"
terraform -chdir=stacks/ai apply -var-file=switches.tfvars
```

A one-off change on top of the file uses `-var`:

```
terraform -chdir=stacks/ai apply -var-file=switches.tfvars -var="copy_enabled=true"
```

| Variable | Default | Recorded cost or risk |
|---|---|---|
| `run_macie_job` | `false` | Starts one one-time Macie job over the raw bucket through `scripts/macie_job.sh` (100% sampling, selector ALL). Leave false until the raw bucket is populated. |
| `copy_enabled` | `false` | False is a dry run: every guard runs and the counts are logged, but nothing is copied. True lets the Lambda copy unflagged objects once every guard passes. The result field paths were validated against real Macie output (job 2 dry run, then a real copy run of 200 objects with 0 flagged objects in the cleared bucket; ADR 0003 and the Macie evidence). A copy is still exposed to the scan-to-copy gap (ADR 0003). The variable alone copies nothing: the Lambda copies when a job-completed event or a manual invocation with a job ID reaches it. |
| `enable_invocation_logging` | `false` | Creates a log group (14-day retention), a delivery role and the account-wide Bedrock logging configuration for the Region. `scripts/check_bedrock_logging.sh` fails the apply if a configuration already exists. The log holds unmasked text (ADR 0007). |
| `bedrock_model_id` | Haiku 4.5 US inference profile | The `kb-query` policy follows the profile. The CLI default is a separate constant (`DEFAULT_MODEL_ID` in `app/kb_query.py`), so change both, or pass `--model-id` or `MODEL_ID` per run. Haiku 5.5 is blocked at the account level (ADR 0006). |

The repo records no dollar figure for any of these.

To ask a question, the CLI reads `KB_ID`, `GUARDRAIL_ID`, `GUARDRAIL_VERSION` (numeric only; DRAFT is refused) and
`KB_QUERY_ROLE_ARN`, or the matching `--kb-id`, `--guardrail-id`, `--guardrail-version` and `--role-arn` flags.
`KB_QUERY_ROLE_ARN` is the ARN of the project's kb-query IAM role, named `verified-claims-ai-kb-query` (the project
name plus `-kb-query`, from `stacks/ai/kb_iam.tf`). The CLI exits 0 when it answers, 1 on error and 3 when the
guardrail intervenes.

The CLI needs boto3 and nothing else outside the standard library. The repo has no requirements file for `app/`; the
only one is `data/requirements.txt`, for the data generator. Under `python -I`, boto3 must be installed in the
interpreter's own environment, for example a virtualenv.

```
python -I -B app/kb_query.py "What does the adjuster note say on one claim?"
```

## Offline tests

None of these call AWS. Run them from the repo root:

```
python -I -B app/tests/test_kb_query.py
python -I -B scripts/tests/test_guardrail_patterns.py      # the data sweep needs data/generate.py output
python -I -B scripts/tests/test_analyze_findings.py
python -I -B scripts/tests/test_prove_custom_identifiers.py
python -I -B scripts/tests/test_phase1_capture.py          # the guard test skips without boto3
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
