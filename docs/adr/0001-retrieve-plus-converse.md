# 0001. Retrieve plus Converse instead of RetrieveAndGenerate

- **Status:** Accepted
- **Date:** 2026-11-07
- **References:** https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-permissions-id.html ("Enforce the use of specific guardrails in model inference requests")

## Context

The `kb-query` role answers questions from the claims knowledge base. Its policy allows the generation model to be
invoked only with the pinned guardrail attached. The generation model is a US inference profile.

Used as `kb-query`, `RetrieveAndGenerate` did not work: all 14 calls were denied at `bedrock:GetInferenceProfile` on
the generation profile, which the role does not allow (`docs/evidence/phase1-kb-guardrail.md`, finding 1). That denial
is a different permission from the guardrail condition.

The AWS page above, under Limitations, advises against using a role that carries a `bedrock:GuardrailIdentifier`
condition with `RetrieveAndGenerate`, `InvokeAgent` or `InvokeInlineAgent`. Those APIs make several `InvokeModel` calls
on the caller's behalf and some of those calls carry no guardrail, which can cause access-denied errors even when the
request names the guardrail. In this repo the only `InvokeModel` allow requires the guardrail identifier
(`stacks/ai/kb_iam.tf`), so a call without it has no allow and is denied. Those APIs would therefore fail closed, not
run unguarded. The two designs cannot work together unless the condition is relaxed, and relaxing it would let
unguarded calls through.

## Decision

- `app/kb_query.py` calls `Retrieve`, then `Converse`. The retrieved chunks go in the system prompt and the question
  is the user message. `guardrailConfig` names the guardrail ID and a numbered version.
- In `kb_iam.tf`, `bedrock:InvokeModel` on the profile and its foundation-model targets is allowed only when
  `bedrock:GuardrailIdentifier` equals the guardrail at its pinned numbered version.
- The policy was not widened to allow `GetInferenceProfile`. `bedrock:RetrieveAndGenerate` was removed from it
  (commit `9ef8f3b`).
- The CLI refuses DRAFT and non-numeric versions before any AWS call (`app/tests/test_kb_query.py`: `DRAFT`, `draft`,
  `1a`, empty and `latest` all exit 1 with no calls made).
- Proof, from live `Converse` calls as `kb-query` (evidence file): no guardrail denied; DRAFT denied; version 1 denied;
  version 2 (the pinned version) allowed.

## Consequences

**Benefits**
- A caller of the role must name the pinned numbered version to invoke the model. The guardrail is always applied to
  the response (AWS page), with the same filters as on input: in `stacks/ai/guardrail.tf` the card, bank account and
  routing entities and the three regexes are enabled for input and output, and both topics apply to both directions.
  No other filter types are configured.
- On an intervention the CLI prints only the block message and `Guardrail: INTERVENED` and exits 3. It prints no
  retrieved chunk, source or partial output (two tests in `test_kb_query.py`).
- The role stays narrow: `Retrieve` on one knowledge base, conditional `InvokeModel`, `ApplyGuardrail` on the guardrail.

**Costs**
- The application builds the prompt and handles retrieval itself.
- "Cited" means the S3 sources of the chunks given to the model. `Converse` produces no citations of its own.

**Known limits**
- **Enforcement is an implicit deny only.** The `kb-query` policy has three Allow statements and no Deny, and the
  Terraform has no Deny on `InvokeModel` for this role. A later policy attachment that grants `InvokeModel` without
  the condition would defeat the requirement. Possible hardening, not applied: an explicit Deny on
  `bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream` with `StringNotEquals` on
  `bedrock:GuardrailIdentifier` at the pinned version, as in the AWS page's examples.
  - Note (2026-12-12): the three Allow statements now apply to all three query roles, which share this policy
    ([0010](0010-identity-aware-retrieval.md)).
- **Input tags.** The AWS page says a caller can skip guardrail evaluation of its prompt by using guardrail input
  tags, while the response is still evaluated. `kb_query.py` does not use input tags, but nothing in IAM stops another
  caller of the role from doing so. Input-side checks on the question are therefore not guaranteed; output checks are.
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
