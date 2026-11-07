# 0001. Retrieve plus Converse instead of RetrieveAndGenerate

- **Status:** Accepted
- **Date:** 2026-11-07

## Context

The `kb-query` role answers questions from the claims knowledge base. Its policy allows the generation model to be
invoked only with the pinned guardrail attached. The generation model is a US inference profile.

Used as `kb-query`, `RetrieveAndGenerate` did not work: all 14 calls were denied at `bedrock:GetInferenceProfile` on
the generation profile, which the role does not allow (`docs/evidence/phase1-kb-guardrail.md`, finding 1). The repo
also records that AWS documents `RetrieveAndGenerate` as making several internal `InvokeModel` calls, some of which may
not carry the guardrail (`app/kb_query.py` docstring; same evidence finding). That conflicts with the policy
requirement above.

## Decision

- `app/kb_query.py` calls `Retrieve`, then `Converse`. The retrieved chunks go in the system prompt and the question
  is the user message. `guardrailConfig` names the guardrail ID and a numbered version.
- The guardrail is enforced by IAM. In `stacks/ai/kb_iam.tf`, `bedrock:InvokeModel` on the profile and its foundation-model
  targets is allowed only when `bedrock:GuardrailIdentifier` equals the guardrail at its pinned numbered version. There is
  no other `InvokeModel` allow, so a call with no guardrail, with DRAFT, or with another version is an implicit deny.
- The role's policy was not widened to allow `GetInferenceProfile`. `bedrock:RetrieveAndGenerate` was removed from it
  (commit `9ef8f3b`).
- The CLI refuses DRAFT and non-numeric versions before any AWS call (`app/tests/test_kb_query.py`: `DRAFT`, `draft`,
  `1a`, empty and `latest` all exit 1 with no calls made).
- Proof, from live `Converse` calls as `kb-query` (evidence file): no guardrail denied; DRAFT denied; version 1 denied;
  version 2 (the pinned version) allowed.

## Consequences

**Benefits**
- The guardrail requirement holds for any caller of the role, not only the CLI.
- On an intervention the CLI prints only the block message and `Guardrail: INTERVENED` and exits 3. It prints no retrieved
  chunk, source or partial output (two tests in `test_kb_query.py`).
- The role stays narrow: `Retrieve` on one knowledge base, conditional `InvokeModel`, `ApplyGuardrail` on the guardrail.

**Costs**
- The application builds the prompt and handles retrieval itself.
- "Cited" means the S3 sources of the chunks given to the model. `Converse` produces no citations of its own.

**Known limits**
- `Retrieve` is not guardrailed. The guardrail assesses the question and the generated answer; chunks in the system
  prompt are not assessed on input. The cleared bucket is the control: 0 planted values in 500 retrieved chunks.
- The IAM condition checks which guardrail version is named, not what that version contains.
- The policy allows `ApplyGuardrail` on the guardrail with no version condition. The CLI does not call it.
- A blocked `Converse` request is written to the invocation log with its original text (evidence, finding 4).
- Topic 1 applies to output, so an answer listing about 10 claim numbers can be blocked (3 are not). See ADR 0002.

## Alternatives considered

1. **`RetrieveAndGenerate` with the policy widened to allow `GetInferenceProfile`.** Not chosen: the evidence records
   the decision not to widen the policy, because some internal calls may not carry the guardrail.
2. **Leave `bedrock:RetrieveAndGenerate` in the policy, unused.** Not chosen: it was removed.

No other alternatives are recorded in the repo.
