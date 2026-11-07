# 0006. Default generation model: Haiku 4.5

- **Status:** Accepted
- **Date:** 2026-11-07

## Context

Answers are generated with `Converse` through a US inference profile, called as the kb-query role. The first default
was `us.anthropic.claude-haiku-5-5`. Haiku 5.5 is blocked at the account level: `Converse` returned AccessDenied
("not available for this account") both before and after the model agreement showed AVAILABLE. A support case is open
and is an owner action (`docs/evidence/phase1-kb-guardrail.md`, Model access; commit `a47b9cc`).

## Decision

- `bedrock_model_id` defaults to `us.anthropic.claude-haiku-4-5-20251001-v1:0` (`stacks/ai/variables.tf`, commit
  `a47b9cc`). The profile is ACTIVE and system-defined, and routes to three Regions. A tiny `Converse` call returned 14
  input and 4 output tokens.
- The CLI has the same default (`DEFAULT_MODEL_ID` in `app/kb_query.py`), overridable with `--model-id` or `MODEL_ID`.
  It sends a 1,024-token answer cap and temperature 0.
- The kb-query `InvokeModel` resources are read from the live profile: the profile ARN plus every foundation-model ARN
  it routes to. A Region added to the profile appears in the next plan (`stacks/ai/kb_iam.tf`).
- Haiku 5.5 is not used.

**If the gate is lifted, as recorded:** change `bedrock_model_id`; per the commit message, only the kb-query policy's
resource list changes. The repo records nothing further.

## Consequences

**Benefits:** the model is one variable; the policy follows the profile rather than a hand-kept ARN list.

**Costs:** the project runs on Haiku 4.5, not the model first chosen.

**Known limits**
- The Terraform default and the CLI default are separate constants and must be changed together.
- Every guardrail and answer measurement in the evidence was taken with Haiku 4.5 (for example the 5 real model answers
  in the digit-run false-positive set, and the topic 1 output limit of about 10 claims). The evidence records no run
  with another model, so those numbers do not carry over to one.
- The repo does not record when, or whether, the Haiku 5.5 gate will be lifted.

## Alternatives considered

1. **Haiku 5.5.** Not usable: blocked at the account level, as above.
