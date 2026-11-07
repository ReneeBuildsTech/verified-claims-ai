# 0007. Bedrock invocation logging is opt-in

- **Status:** Accepted
- **Date:** 2026-11-07

## Context

Bedrock model invocation logging is one account-wide setting per Region. `PutModelInvocationLoggingConfiguration`
replaces whatever is there (`scripts/check_bedrock_logging.sh`). The project wants a record of `Converse` calls
(operation, caller, stop reason, token counts) as evidence for the guardrail.

## Decision

- Logging is behind `enable_invocation_logging`, default `false` (`stacks/ai/variables.tf`). When true, Terraform creates
  a log group, a delivery role and the logging configuration.
- Retention is 14 days (`invocation_log_retention_days`, default 14). Text delivery is on; image, embedding and video
  delivery are off (`stacks/ai/bedrock_logging.tf`).
- **Guard script.** `check_bedrock_logging.sh` runs before the configuration is created. It reads the Region's current
  configuration and exits 1 if one exists, so Terraform never replaces a configuration it did not create. It prints a
  verdict only, no configuration contents. It runs when its resource is created, and that resource is replaced only if
  the Region changes. No configuration existed when this stack was applied (evidence).

## Consequences

**Benefits:** the log shows operation, caller, stop reason and token counts for each `Converse` call, which
`scripts/capture/phase1_capture.py` reads; the guard prevents an overwrite; the setting is off unless chosen.

**Costs:** the log stores prompt and response text for 14 days.

**Known limits** (`docs/evidence/phase1-kb-guardrail.md`, findings 4 to 6)
- Invocation logs hold the original, unmasked prompt and response text whatever the guardrail did. That includes
  blocked `Converse` requests (operation `Converse`, 0 input tokens, stop reason, guardrail trace, original text) and
  the synthetic card, routing, MBI and commercial member ID values sent during testing.
- `ApplyGuardrail` calls do not appear in it: none of 53 recorded calls did. For those, the API response is the
  evidence.
- The setting is account-wide per Region. It also recorded calls from a principal outside this project's roles to a
  different model, which are not part of this project, so its scope is wider than this stack.
- The guard cannot see a configuration created outside Terraform after the guard has run.
- Embedding-model calls are logged, and the entry holds the input text. A check on 2026-11-07 (not recorded in the
  evidence file) read one `InvokeModel` entry made by the kb-service role: `input.inputBodyJson.inputText` is a
  string, next to `dimensions`, `embeddingTypes` and an input token count. No embedding vector is present: `output`
  holds only a content type. This is one entry; the others were not checked. The setting
  `embedding_data_delivery_enabled = false` keeps the vectors out of the log; it does not keep the calls out, and it
  does not keep the input text out. The repo does not say which setting governs the input text. The result fits text
  delivery being on (the input is text) and embedding delivery being off (the output is a vector), but no setting was
  changed to test that.

## Alternatives considered

1. **Let Terraform replace an existing configuration.** Not chosen: the guard script exists so that Terraform is never
   the thing that silently overwrites one.
