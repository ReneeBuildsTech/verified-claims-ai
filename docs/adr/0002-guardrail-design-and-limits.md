# 0002. Guardrail design and its limits

- **Status:** Accepted
- **Date:** 2026-11-07

## Context

The knowledge base holds only objects that passed Macie screening. The guardrail is a second control on what a
question may ask and what an answer may contain. The built-in bank account and routing entities fire only with keyword
context (a label or request wording), so bare numbers pass them. The guardrail is published as numbered versions;
version 2 is current.

## Decision

Defined in `stacks/ai/guardrail.tf` and `stacks/ai/guardrail_patterns.json`.

- **Tier:** Classic. Per the Terraform comment: sensitive-information filters and regexes are not tiered, the content
  is English, the topic definitions fit Classic's 200-character limit, and STANDARD would require cross-Region
  guardrail inference.
- **Built-in entities:** `CREDIT_DEBIT_CARD_NUMBER`, `US_BANK_ACCOUNT_NUMBER`, `US_BANK_ROUTING_NUMBER`, BLOCK on input
  and output.
- **Regex filters**, BLOCK on input and output: Medicare beneficiary ID (planted format), commercial member ID (3
  uppercase letters and 9 digits), and a digit run `[0-9]{9,17}`, added in version 2 (commit `90a0ffc`).
- **Two denied topics:** bulk identifier extraction; personal payment or health identifiers.
- **Fixed block messages** that do not echo the input or output.
- Topic 1 was meant to be input-only. aws provider 6.72.0 (the locked version) exposes no per-direction fields on
  topics, so it applies to input and output.

Measured results (`docs/evidence/phase1-kb-guardrail.md`):

| Bare value, neutral sentence | Version 1 | Version 2 |
|---|---|---|
| Card number (2 values) | blocked | blocked |
| Bank-account-style, 10, 13, 17 digits | missed (3 of 3) | blocked |
| Routing-style, 9 digits | missed | blocked |

- Version 2: 9 of 9 blocked cases intervened. Separately, 4 of 4 negative-control questions were not blocked and no
  filter fired on them (one claim number, one policy number, an adjuster-note question, a multi-claim answer).
- Separator and encoding variants on version 2: 5 of 10 blocked, 5 evade. Blocked: card grouped 4-4-4-4 with spaces or
  hyphens, and a 13-digit account grouped with spaces or hyphens or split 5+8 (the card entity fires because 13 digits is
  card-length; other lengths were not tested). Evade: routing grouped 3-3-3 with spaces or hyphens, routing 4+5 with a
  hyphen, full-width digits, zero-width spaces between digits.
- Digit-run false positives: 0, across 800 fields and 200 whole-object texts of cleared objects, 20 Retrieve queries,
  the benign CLI question plus those 4 negative controls (5 questions in all), 1,200 non-planted fields of
  sensitive objects and 5 real model answers. It matches all 614 planted card, bank account, routing and commercial
  member ID values.

## Consequences

**Benefits**
- Bare card, account-style and routing-style numbers are blocked without keyword context.
- Block messages are fixed strings and do not echo the blocked text.
- The patterns are in JSON, so `scripts/tests/test_guardrail_patterns.py` tests what is deployed.

**Costs**
- The digit-run pattern has no boundary and no context. It blocks any run of 9 or more digits, not only 9 to 17, and
  matches inside longer runs and alphanumerics. Measured blocks include unseparated phone numbers, epoch and compact
  timestamps, ZIP+4, SSN without separators, dollar amounts typed without commas and ISBN-13.
- On output, a model answer containing such a run is blocked.

**Known limits**
- Anything that leaves no run of 9 digits evades the digit-run pattern, as do non-ASCII digits. Not fixed.
- Topic 1 applies to output: an answer listing about 10 claim numbers can be blocked; 3 are not. The CLI defaults to 5
  results.
- The guardrail does not assess retrieved chunks (ADR 0001).
- Invocation logs hold unmasked prompts and responses, including blocked ones (evidence, finding 4).
- Note (2026-12-12): legitimate questions and answers can be blocked too, depending on wording
  (`docs/evidence/phase1-identity-retrieval.md`).

## Alternatives considered

1. **Built-in entities only (version 1).** Replaced: it missed the bare account-style and routing-style values above.
2. **STANDARD tier.** Not chosen, for the reasons in the Terraform comment above.
3. **Topic 1 on input only.** Not available with provider 6.72.0.
