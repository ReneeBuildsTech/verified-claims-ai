# 0004. Separate roles for the knowledge base

- **Status:** Accepted
- **Date:** 2026-11-07

## Context

Four jobs touch the knowledge base: Bedrock reading data to build it, a person or the CLI asking questions, a person
running ingestion, and Bedrock delivering invocation logs. Each gets its own role (`stacks/ai/kb_iam.tf`,
`bedrock_logging.tf`). Counts below are from `docs/evidence/phase1-kb-guardrail.md`.

## Decision

| Role | Assumed by | Allowed (statements / actions) |
|---|---|---|
| kb-service | Bedrock service; trust requires the account and one knowledge base | 4 / 8: list and read the cleared bucket, embed with one model, five S3 Vectors actions on one index |
| kb-query | principals in a local-only variable (at least one) | 3 / 3: `Retrieve` on the KB, `InvokeModel` only with the pinned guardrail (ADR 0001), `ApplyGuardrail` |
| kb-ingest | principals in a local-only variable (at least one) | 1 / 3: start, get and list ingestion jobs on the KB |
| logging delivery | Bedrock service; trust requires the account and any Bedrock resource in the Region | 1 / 2: create a log stream and put events, on one stream |

Note (2026-12-12): [0010](0010-identity-aware-retrieval.md) adds three roles: two persona query roles
(`kb-query-property`, `kb-query-auto`) and `kb-tag`.

- The raw bucket is not referenced in any of these policies (0 occurrences of its name in each).
- **Two-step trust pin.** The knowledge base needs the service role before it exists, so its ID is unknown at first
  apply. The first apply trusted `knowledge-base/*` in the account and Region; a second apply set `kb_trust_pin_id`
  (a local-only variable) and pinned the trust to the one knowledge base.
- **Role proofs: 11 of 11 AccessDenied.** kb-query cannot start an ingestion job (1); kb-ingest cannot `Retrieve` (1)
  or call the model (1); neither role can list or read the raw or cleared bucket (8).
- **Access Analyzer `ValidatePolicy`:** 8 documents (identity and trust policy for each of the 4 roles), 0 errors,
  0 security warnings, 0 warnings, 0 suggestions. This is a syntax and best-practice check. It is not a proof of least
  privilege; least privilege here rests on the statement lists above and the 11 denial proofs.

## Consequences

**Benefits:** a question-asking identity cannot start ingestion; an ingestion identity cannot query or call the
model; neither can read the buckets; the service role cannot see the raw bucket.

**Costs:** four roles and policies to keep in step, and a second apply to pin the trust.

**Known limits**
- Until the second apply, the service role's trust covers any knowledge base in the account and Region.
- The logging role's trust covers any Bedrock resource in the account and Region, not one resource.
- The 11 proofs cover 11 specific actions, not every action the roles lack.
- Who can assume kb-query and kb-ingest is set in local-only variable files that are not committed, so this record
  does not name who.
- In this deployment the same IAM user is trusted to assume both human roles (set in uncommitted variable files), so
  the separation limits what a session can do, not who can do it. The proofs ran as assumed-role sessions of each
  role.
- The kb-query `ApplyGuardrail` allow has no version condition (ADR 0001).
