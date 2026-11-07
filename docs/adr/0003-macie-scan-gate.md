# 0003. Macie scan gate before the cleared bucket

- **Status:** Accepted
- **Date:** 2026-11-07

## Context

The knowledge base may read only objects that Macie did not flag. The raw bucket holds 500 synthetic claims: 300 carry
planted sensitive fields (card, bank account, routing number, Medicare ID, commercial member ID) and 200 are clean
(`docs/evidence/phase1-macie-detection.md`). A Lambda copies unflagged raw objects to the cleared bucket.

## Decision

- **Two Macie jobs** over the raw bucket. Job 1 uses managed identifiers only. Job 2 adds two custom identifiers
  (routing number, commercial member ID), because managed identifiers have no detector for those two.
  `scripts/macie_job.sh` creates a job with sampling 100% and the managed identifier selector set explicitly to ALL,
  because provider 6.72.0 cannot set the selector and the API default is RECOMMENDED. It cancels the job if it does not
  read back ALL and 100.
- **Trigger:** a CloudWatch Logs subscription filter for `JOB_COMPLETED` events. EventBridge is not used: it carries
  findings, not job completion (`stacks/ai/lambda.tf`).
- **Guards, all run before the first copy; any doubt raises `Refused` and nothing is copied** (`lambda/handler.py`):
  the event's job ID must equal the ID registered in SSM (a placeholder is refused); job status COMPLETE; the job log
  has no account or bucket error events and no cancellation; every raw object has a result with status COMPLETE and no
  result names an object outside raw; every finding's object must also be flagged by the parsed results.
- **Flagged** means any managed or custom detection, in results or findings. Flagged objects are dropped whole. After
  copying, the Lambda raises if a flagged key is in cleared or a copied key is missing.
- **Fail-closed parsing** (`macie_counts.py`): a count is an int or a string of up to 18 ASCII digits; bool, None,
  float, signs, whitespace and non-ASCII digits are refused, and messages name the field and type, never the value. An
  absent custom-identifier block means no detections; a custom detection with no count counts as a hit.
- **Job registration:** Terraform creates the SSM parameter with a placeholder and ignores later value changes.
  `macie_job.sh` writes the real job ID only after reading the job back (name, selector, sampling, custom identifier
  set), saves an earlier job's ID in a baseline parameter, and refuses a reused client token.
- **Automated discovery stays off.** `macie_automated_discovery_off.sh` disables it if enabled and fails the apply
  unless it reads back DISABLED; the results repository and the job depend on it.
- **`copy_enabled` defaults to false.** All guards run and counts are logged, with decision `DRY_RUN_NO_COPY`, but
  nothing is copied. The Lambda treats any value other than `true` as false.

| | Job 1 (managed only) | Job 2 (managed + custom) |
|---|---:|---:|
| Planted-sensitive objects flagged | 277 of 300 | 300 of 300 |
| Planted-sensitive objects missed | 23 | 0 |
| Clean objects flagged | 0 of 200 | 0 of 200 |
| Objects the dry run would copy | 223 | 200 |

Job 1 missed the 23 objects that held only routing numbers or commercial member IDs. The real copy run for job 2
copied 200 objects with 0 flagged objects in cleared; a second invocation gave the same result. 0 of 200 copied
objects differ in size or ETag from raw.

## Consequences

**Benefits:** a failed, partial or unparseable scan stops the copy instead of passing objects through; the findings
and the result files must agree; the default is a dry run.

**Costs:** fail-closed refusals are real. The first two automatic runs for job 2 were refused because result files
serialize counts as digit strings while the API returns integers; the strict parser fixed that. Every raw object needs
a result, so objects added to raw after a job are refused until a job covers them.

**Known limits**
- **Scan-to-copy gap.** The guards compare object keys and statuses, not content. `copy_object` is called without an
  object version or ETag, and the Terraform defines no versioning on the raw bucket. An object overwritten between the
  scan and the copy would be copied unscanned. The evidence records one check (0 raw objects modified after the
  pre-copy newest timestamp); it is a measurement, not a control.
- The custom identifiers match only near a keyword (30 characters for routing number, 40 for member ID), so a value
  without the keyword would not be flagged by them.
- The job is a one-time scan of the raw bucket; no rescan is scheduled.

## Alternatives considered

1. **Managed identifiers only (job 1).** Replaced by job 2: it missed 23 planted objects.
2. **The provider's classification job resource.** Not used: it cannot set the managed identifier selector.
3. **EventBridge as the trigger.** Not used: it does not carry job completion.
