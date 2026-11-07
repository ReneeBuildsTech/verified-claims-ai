# Phase 1 evidence: Macie detection of planted synthetic data

Counts only. This file contains no account IDs, bucket names, ARNs, job IDs, object keys or sample values.
All data is synthetic (500 generated insurance claims; 300 carry planted sensitive fields, 200 are clean).
Date: 2026-11-06. Reproduce the per-job tables with `scripts/analyze_findings.py --job-id <id>`.

## Summary

| | Job 1: managed identifiers only | Job 2: managed + custom identifiers |
|---|---:|---:|
| Planted-sensitive objects flagged | 277 of 300 | 300 of 300 |
| Planted-sensitive objects missed | 23 | 0 |
| Clean objects flagged (false positives) | 0 of 200 | 0 of 200 |
| Objects the dry run would copy | 223 | 200 |

Managed identifiers cover card numbers, bank accounts and Medicare beneficiary IDs. They have no detector for
bank routing numbers or commercial plan member IDs, so job 1 could not flag objects holding only those types
(23 objects). Job 2 adds two custom data identifiers (routing number, commercial member ID) and closes that gap.

## Job 1 (job-1-managed-only)

- Findings: 277 (277 distinct objects, one finding per object). Finding types: SensitiveData:S3Object/Financial 115, SensitiveData:S3Object/Multiple 115, SensitiveData:S3Object/Personal 47.
- Objects per detection type (objects, not occurrences):
  - `BANK_ACCOUNT_NUMBER`: 144 objects
  - `CREDIT_CARD_NUMBER`: 163 objects
  - `USA_MEDICARE_BENEFICIARY_IDENTIFIER`: 162 objects

| Planted type | Planted | Flagged | Missed | Detected but not planted |
|---|---:|---:|---:|---:|
| card_number | 163 | 163 | 0 | 0 |
| bank_account | 144 | 144 | 0 | 0 |
| routing_number | 145 | 0 | 145 | 0 |
| health_id_mbi | 162 | 162 | 0 | 0 |
| health_id_commercial | 162 | 0 | 162 | 0 |

- False positives: 0 clean objects flagged; 0 flags for a planted type the manifest does not list; 0 objects flagged only for a type outside the planted set.
- Dry-run summary (copy disabled): raw 500, analyzedComplete 500, findings 277, flaggedByResults 277, flaggedByFindings 277, flagged 277, wouldCopy 223, decision DRY_RUN_NO_COPY.

## Job 2 (job-2-custom-identifiers)

- Findings: 300 (300 distinct objects, one finding per object). Finding types: SensitiveData:S3Object/CustomIdentifier 23, SensitiveData:S3Object/Financial 34, SensitiveData:S3Object/Multiple 229, SensitiveData:S3Object/Personal 14.
- Objects per detection type (objects, not occurrences):
  - `BANK_ACCOUNT_NUMBER`: 144 objects
  - `CREDIT_CARD_NUMBER`: 163 objects
  - `USA_MEDICARE_BENEFICIARY_IDENTIFIER`: 162 objects
  - `verified-claims-ai-commercial-member-id` (custom): 162 objects
  - `verified-claims-ai-routing-number` (custom): 145 objects

| Planted type | Planted | Flagged | Missed | Detected but not planted |
|---|---:|---:|---:|---:|
| card_number | 163 | 163 | 0 | 0 |
| bank_account | 144 | 144 | 0 | 0 |
| routing_number | 145 | 145 | 0 | 0 |
| health_id_mbi | 162 | 162 | 0 | 0 |
| health_id_commercial | 162 | 162 | 0 | 0 |

- False positives: 0 clean objects flagged; 0 flags for a planted type the manifest does not list; 0 objects flagged only for a type outside the planted set.
- Discovery-result files: 500 records, 500 distinct objects, 0 with a status other than COMPLETE; the flagged set from the result files equals the flagged set from the findings (0 differences in either direction).
- Dry-run summary (copy disabled): raw 500, analyzedComplete 500, findings 300, flaggedByResults 300, flaggedByFindings 300, flaggedByCustomIdentifier 232, flagged 300, wouldCopy 200, decision DRY_RUN_NO_COPY.
- The first two automatic runs of the copier for this job were refused (fail-closed) because discovery-result files serialize
  `customDataIdentifiers.totalCount` and detection counts as digit strings while the API returns integers. After a strict shared
  numeric parser replaced the integer-only check, the dry run above passed.

## Stage E: real copy run (job 2)

Run with copy enabled for the job-2 event; flagged objects are dropped whole and never copied.

- Run summary: raw 500, analyzedComplete 500, findings 300, flagged 300, wouldCopy 200, decision COPIED, copied 200, clearedTotal 200, flaggedInCleared 0.
- A second invocation with the same event returned the identical summary and the same 200 cleared objects (idempotent); 0 Lambda errors, 0 throttles.

Proofs from live bucket listings and the Macie findings API (re-measured when this file was generated):

| Check | Result |
|---|---|
| Objects in raw / flagged for job 2 / objects in cleared | 500 / 300 / 200 |
| Cleared minus (raw minus flagged) | 0 |
| (Raw minus flagged) minus cleared | 0 |
| Cleared intersect flagged | 0 |
| Planted-sensitive objects in cleared (per manifest) | 0 |
| Clean objects in cleared (per manifest) | 200 |
| Size or ETag mismatches, raw vs cleared | 0 of 200 |
| Server-side encryption of copied objects | AES256 200 |
| Raw objects modified after the pre-copy newest timestamp | 0 |

Both buckets use SSE-S3 default encryption with all four public-access-block settings enabled.

As of 2026-11-07, `copy_enabled` is false in the applied configuration and a plain `terraform plan` reports no changes.
