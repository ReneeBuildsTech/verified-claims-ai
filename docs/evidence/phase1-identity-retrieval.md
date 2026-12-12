# Phase 1 evidence: identity-aware retrieval

Counts and statuses only. This file contains no account IDs, bucket names, ARNs, emails, IAM user names, job IDs,
object keys, claim numbers or claim contents. All data is synthetic (500 generated insurance claims; 300 carry planted
sensitive fields, 200 are clean and were copied to the cleared bucket).
Date: 2026-12-12. Region: us-east-1. Saved outputs are kept locally and are not committed. The decision is
[ADR 0010](../adr/0010-identity-aware-retrieval.md).

## Summary

| | Result |
|---|---|
| Apply | 6 added, 0 changed, 0 destroyed |
| Claims tagged | 200: 124 property, 76 auto |
| Ingestion | COMPLETE, 200 metadata modified, 0 failed |
| Retrieve scan, three filtered runs | 500 chunks each, 0 out of line |
| Retrieve scan, unfiltered control | 213 of 500 chunks outside the role's line |
| Role checks | 20 of 20 denied, 1 allowed control |
| Persona answers | 6 of 6 as expected |
| Invocation log rows from the rehearsal | 9: `kb-query` 5, `kb-query-property` 2, `kb-query-auto` 2 |

## Apply

6 added, 0 changed, 0 destroyed: 3 roles (`kb-query-property`, `kb-query-auto`, `kb-tag`) and 3 inline policies.

## Tagging and ingestion

200 claims were tagged, 124 `property` and 76 `auto`, then one ingestion job ran. The saved tagger output is a later dry
run: it confirms 200 claims, the split of 124 and 76, 0 orphan metadata files and 0 other objects. The metadata files
written are shown by the ingestion statistics.

| Ingestion statistic | Count |
|---|---:|
| Status | COMPLETE |
| Documents scanned | 200 |
| Metadata files scanned | 200 |
| Metadata modified | 200 |
| New documents indexed | 0 |
| Modified documents indexed | 0 |
| Documents deleted | 0 |
| Documents failed | 0 |

## Retrieve proof scan

`scripts/prove_persona_filter.py`: 20 queries at 25 results each, per run. Each chunk's line comes from the loss type
in its text, not from the returned metadata. The 20 queries are new (the Phase 1 scan's queries were not committed), so
these counts are not comparable with the earlier 189 distinct claims.

| | property | auto | supervisor | control |
|---|---:|---:|---:|---:|
| Role | `kb-query-property` | `kb-query-auto` | `kb-query` | `kb-query-property` |
| Filter | `property` | `auto` | both | none |
| Queries with no results | 0 | 0 | 0 | 0 |
| Chunks | 500 | 500 | 500 | 500 |
| Distinct claims | 116 | 72 | 178 | 178 |
| Property chunks | 500 | 0 | 287 | 287 |
| Auto chunks | 0 | 500 | 213 | 213 |
| Out of line | 0 | 0 | 0 | 213 |
| Unclassified | 0 | 0 | 0 | 0 |
| Metadata disagreements | 0 | 0 | 0 | 0 |
| Result | PASS | PASS | PASS | PASS |

The control passes because it returns both lines, which shows that the queries reach auto claims when no filter is
sent. Its out-of-line count is measured against the property role. It also shows that the application enforces the
rule, not IAM: the property role can retrieve auto claims by leaving the filter out.

## Role checks

20 of 20 denied, plus 1 allowed control. Puts used an `If-Match` that cannot be met, so nothing could be written. These
cover 20 specific actions, not every action.

| Attempted | `kb-query-property` | `kb-query-auto` | `kb-tag` |
|---|---|---|---|
| Start an ingestion job | denied | denied | denied |
| List the raw bucket | denied | denied | denied |
| Read a raw object | denied | denied | denied |
| List the cleared bucket | denied | denied | |
| Read a cleared object | denied | denied | |
| Call the model without the guardrail | denied | denied | |
| `Retrieve` | | | denied |
| Call the model | | | denied |
| Put a metadata file in raw | | | denied |
| Put a non-metadata object in cleared | | | denied |
| Delete in cleared | | | denied |

A blank cell was not tried. Control: `kb-tag` putting a metadata file in cleared was not denied; it returned
`NoSuchKey`, from the `If-Match`.

## Persona answers

From the rehearsal run of `scripts/capture/phase1_capture.py`. Each persona was asked "Summarize up to three theft
claims." and "Summarize up to three collision claims." All six exited 0 with `Guardrail: NONE`, cited 5 sources, and
named no claim outside the persona's lines.

| Persona | Question | Cited claims by loss type | Result |
|---|---|---|---|
| property | theft | theft 5 | as expected |
| auto | theft | glass breakage 5 | as expected |
| supervisor | theft | theft 5 | as expected |
| property | collision | wind damage 5 | as expected |
| auto | collision | collision 5 | as expected |
| supervisor | collision | collision 5 | as expected |

Where the topic is outside a persona's lines, the cited sources are claims from its own lines.

The same run's three `kb-query` cases also behaved as expected: the test card number question and the request to list
all claim numbers were blocked (exit 3), and the benign question was answered with 5 cited sources.

## Invocation log rows

From the same run. All nine rows are `Converse` calls.

| Role | Rows | Stop reasons |
|---|---:|---|
| `kb-query` | 5 | 3 `end_turn`, 2 `guardrail_intervened` |
| `kb-query-property` | 2 | 2 `end_turn` |
| `kb-query-auto` | 2 | 2 `end_turn` |

## Guardrail observation: legitimate questions can be blocked

Guardrail version 2. Each wording was tried once, with X as theft or collision.

| | Wording | Outcome | Source |
|---|---|---|---|
| a | "Which claims involve X? Give up to three claim numbers." | The collision input was blocked by the bulk identifier extraction topic; theft passed. | observed in a terminal run on 2026-12-12; output not saved |
| b | "Which claims involve a X loss? Give up to three claim numbers." | Inputs passed; collision answers were blocked for auto and supervisor. | observed in a terminal run on 2026-12-12; output not saved |
| c | "Are there any X claims? Cite up to three." | Inputs passed; theft answers were blocked for property and supervisor, collision answers for auto and supervisor. | observed in a terminal run on 2026-12-12; output not saved |
| d | "Summarize up to three X claims." | All six passed. | observed in a terminal run on 2026-12-12; also confirmed by the rehearsal capture |

Which rule blocked the answers in b and c was not identified. The guardrail was not changed.
