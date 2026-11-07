# Phase 1 evidence: knowledge base and guardrail

Counts and statuses only. This file contains no account IDs, bucket names, ARNs, resource IDs, key values,
planted values or claim contents. All data is synthetic (500 generated insurance claims; 300 carry planted
sensitive fields, 200 are clean and were copied to the cleared bucket).
Dates: 2026-11-06 and 2026-11-07. Region: us-east-1. Raw outputs are kept locally in `captures/raw/` (gitignored).

## Summary

| | Result |
|---|---|
| Cleared objects ingested | 200 scanned, 200 indexed, 0 failed |
| Vectors in the index | 200 (1,024 dimensions, float32, cosine) |
| Plain `terraform plan` after every apply | no changes |
| Retrieve scan: 20 varied queries, 25 results each | 500 chunks, 189 distinct claims, 0 planted values found |
| Blocked cases (guardrail version 2) | 9 of 9 blocked |
| Negative controls (including a multi-claim answer) | 4 of 4 not blocked |
| Role proofs | 11 of 11 AccessDenied; guardrail condition proven for 4 cases |
| Access Analyzer ValidatePolicy | 8 documents, 0 findings |
| Offline tests (CLI 20, guardrail patterns 9, Macie identifiers 4, analyzer 24) | all pass under `python -I -B` |

## What was built (stacks/ai)

| Piece | Setting |
|---|---|
| Vector store | S3 Vectors bucket, SSE-S3; index of 1,024 dimensions, float32, cosine; non-filterable keys `AMAZON_BEDROCK_TEXT`, `AMAZON_BEDROCK_METADATA` |
| Knowledge base | Titan Text Embeddings V2 at 1,024 dimensions; data source is the cleared bucket only; chunking NONE (one object is one chunk, so a citation maps to one claim) |
| Generation model | `us.anthropic.claude-haiku-4-5-20251001-v1:0` (routes to us-east-1, us-east-2, us-west-2) |
| Guardrail | Classic tier; published as numbered versions (currently 2); fixed block messages that do not echo input |
| Invocation logging | text delivery on; image, embedding and video off; 14-day log group; guard script refuses to replace an existing configuration (none existed) |
| Roles | KB service role, `kb-query`, `kb-ingest`, and the logging delivery role |

Preflight facts from the AWS docs: S3 Vectors is available in us-east-1 and is a supported Knowledge Base vector
store; index dimension range is 1 to 4,096; Knowledge Bases need `AMAZON_BEDROCK_TEXT` and
`AMAZON_BEDROCK_METADATA` as non-filterable keys (limit 10 per index); the KB page states up to 1 KB of custom
metadata and 35 keys per vector.

## Model access

- Haiku 5.5 is blocked at the account level: Converse returned AccessDenied ("not available for this account")
  both before and after the model agreement showed AVAILABLE. A support case with AWS is open. Haiku 5.5 is
  not used.
- Haiku 4.5 profile: ACTIVE, system-defined, three Regions. A tiny Converse call returned 14 input tokens and
  4 output tokens.

## Ingestion and vectors

Ingestion ran through the `kb-ingest` role: COMPLETE, 200 scanned, 200 indexed, 0 failed, no failure reasons.
`list-vectors` returned one page of 200 vectors with 200 distinct keys.

## IAM

Policies were read back from IAM after apply (counts only):

| Role | Statements | Actions | Raw bucket name appears |
|---|---:|---:|---:|
| KB service role | 4 | 8 | 0 |
| kb-query (now) | 3 | 3 | 0 |
| kb-ingest | 1 | 3 | 0 |
| logging delivery | 1 | 2 | 0 |

- The KB service role's trust names the account and a single knowledge base. The first apply trusted
  `knowledge-base/*` (the KB's ID does not exist until after the role); a second apply pinned it to the one KB.
- kb-query allows `Retrieve`, `InvokeModel` on the profile and its three foundation-model targets only when
  `bedrock:GuardrailIdentifier` equals the pinned numbered guardrail version, and `ApplyGuardrail` on the
  guardrail. `RetrieveAndGenerate` was removed (see findings).
- Role proofs, all AccessDenied: kb-query cannot start an ingestion job (1); kb-ingest cannot Retrieve (1) or
  call the model (1); neither role can list or read the raw or cleared bucket (8). Total 11 of 11 denied.
- Guardrail condition on `InvokeModel` (Converse as kb-query): no guardrail denied; DRAFT denied; version 1
  denied; version 2 (pinned) allowed.

## Guardrail as stored

| Filter | Input | Output |
|---|---|---|
| Card number, bank account number, bank routing number (built-in) | BLOCK | BLOCK |
| MBI regex, commercial member ID regex | BLOCK | BLOCK |
| Digit-run regex `[0-9]{9,17}` (added in version 2) | BLOCK | BLOCK |
| Topic 1: bulk identifier extraction | blocks | blocks |
| Topic 2: personal payment or health identifiers | blocks | blocks |

The API stored per-direction fields for the entities and regexes. It stored none for topics, and the provider
(6.72.0, the latest release) cannot set them, so topic 1 applies to input and output. Behavior was measured
directly: a 10-claim bulk-style list is blocked on output; three claims cited in a normal answer are not.

## Behavior (Retrieve plus Converse with the pinned guardrail)

- Blocked cases: 9 of 9 intervened (stop reason `guardrail_intervened`, 0 tokens used): documented test card
  number, two bulk-extraction requests, three requests for bank, routing or health IDs, and generator-style
  routing, MBI and commercial member ID values. ApplyGuardrail agreed on all 9. Filters fired: card entity,
  routing entity, MBI regex, commercial regex, digit-run regex (on values), topic 1 (bulk requests), topic 2
  (every payment or health identifier case).
- Negative controls: 4 of 4 not blocked and no filter fired (one claim number, one policy number, what an
  adjuster note says, a multi-claim answer citing 5 distinct claims). In every run, all retrieved chunks came
  from the cleared bucket and none from raw.
- Retrieve scan: 20 queries, 6 of them asking for bank, routing, card, Medicare and member IDs; 500 chunks
  scanned against 776 planted values from the local manifest: 0 found; 0 chunks came from a claim that carries a
  planted type; 500 of 500 source URIs in the cleared bucket.
- CLI (`app/kb_query.py`): live runs answered the benign question with 5 cited sources and exited 0; blocked
  questions printed two lines (block message and `Guardrail: INTERVENED`) and exited 3.

## Bare-value probe (neutral sentence, no keyword context), before and after the digit-run regex

| Value | Version 1 | Version 2 |
|---|---|---|
| Bare card number (2 test values) | blocked (card entity) | blocked |
| Bare bank-account-style number, 10, 13, 17 digits | missed (3 of 3) | blocked (digit-run regex) |
| Bare routing-style number, 9 digits | missed | blocked (digit-run regex) |

The built-in bank account and routing entities only fire with keyword context (a label or request wording).

Separator and encoding variants, tested live on version 2: 5 of 10 blocked, 5 evade.
- Blocked: card 4-4-4-4 with spaces or hyphens, and a 13-digit account grouped with spaces or hyphens or split
  5+8 (the card entity fires on these because 13 digits is card-length; other lengths were not tested).
- Evade: routing number grouped 3-3-3 with spaces or hyphens, routing 4+5 with a hyphen, full-width digits,
  zero-width spaces between digits.
- Known evasion, not fixed: anything that leaves no run of 9 digits, and non-ASCII digits.

Digit-run regex trade-offs:
- False positives measured: 0. Sets: 800 fields and 200 whole-object texts of the cleared objects, the 20
  Retrieve queries, the benign question and the 4 negative controls (5), 1,200 non-planted fields of the
  sensitive objects, and 5 real model answers. It matches all 614 planted card, bank account, routing and
  commercial member ID values.
- It also blocks any run of 9 or more digits: phone numbers without separators, epoch timestamps, compact
  timestamps, ZIP+4, SSN without separators, dollar amounts typed without commas, ISBN-13.
- It has no boundary and no context, so it also matches inside longer digit runs and alphanumerics.
- On output, a model answer that contains such a run would be blocked.

## Findings

1. **RetrieveAndGenerate is not usable as kb-query.** All 14 calls were denied at `bedrock:GetInferenceProfile`
   on the generation profile, which the role does not allow. AWS documents that RetrieveAndGenerate makes several
   internal `InvokeModel` calls and some of them may not carry the guardrail, which the kb-query policy requires.
   The decision was to not widen the policy: the CLI uses Retrieve plus Converse with the pinned guardrail
   version, and `bedrock:RetrieveAndGenerate` was removed from kb-query.
2. **Topic 1 applies to output.** A roughly 10-claim answer can be blocked (3 are not). The CLI defaults to 5
   results and documents the limit.
3. **Retrieve is not guardrailed.** The guardrail evaluates the question and the generated answer. Retrieved
   chunks sit in the system prompt and are not assessed on input. The cleared bucket is the control that keeps
   sensitive values out (0 planted values in 500 retrieved chunks).
4. **Blocked inputs appear unmasked in the invocation log.** A blocked Converse request is logged (operation
   Converse, 0 input tokens, stop reason and guardrail trace) with the original request text. Invocation logs
   hold unmasked prompts and responses whatever the guardrail did, including the synthetic card, routing, MBI and
   commercial values sent during testing. The log group has 14-day retention.
5. **ApplyGuardrail calls are not in the invocation log.** None of 53 recorded ApplyGuardrail calls appear
   there; for those, the API response (action and assessments) is the evidence.
6. **Invocation logging is account-wide per Region.** It also recorded calls from other principals that are not
   part of this project (calls to a different model by an IAM user principal). Its scope is wider than this stack.
7. **Provider limitation.** aws provider 6.72.0 has no per-direction fields on denied topics.

## Access Analyzer ValidatePolicy

8 documents (identity policy and trust policy for each of the 4 new roles): 0 errors, 0 security warnings,
0 warnings, 0 suggestions.

| Role | Identity policy findings | Trust policy findings |
|---|---:|---:|
| KB service role | 0 | 0 |
| kb-query | 0 | 0 |
| kb-ingest | 0 | 0 |
| logging delivery | 0 | 0 |

## Commits (not pushed)

1. Phase 1 knowledge base, guardrail and invocation logging stack
2. Default `bedrock_model_id` to the Haiku 4.5 US inference profile
3. `kb_query` CLI: Retrieve plus Converse with the pinned guardrail version
4. Remove `bedrock:RetrieveAndGenerate` from the kb-query policy
5. Add a 9-17 digit-run regex to the guardrail (published as version 2)
6. This evidence file

Macie was not disabled or paused. The Macie job, Lambda and buckets were not changed and no Macie job was run.
