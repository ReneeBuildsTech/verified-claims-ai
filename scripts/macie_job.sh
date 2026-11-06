#!/usr/bin/env bash
# Create or cancel the one-time Macie classification job for the raw bucket.
#
# Why a script and not aws_macie2_classification_job: the AWS provider (6.72.0)
# has no managed_data_identifier_selector argument, and the API default when the
# selector is omitted is RECOMMENDED, not ALL. This script sets it explicitly:
#   --managed-data-identifier-selector ALL
# and fails (cancelling a job it just created) if the job does not report ALL.
#
# create (idempotent):
#   0. Automated sensitive data discovery guard: read its status; if it is not
#      DISABLED, disable it; fail (before anything else) unless it reads back
#      DISABLED.
#   1. If a non-cancelled job named JOB_NAME tagged stack=TAG_STACK already exists
#      (any status, including COMPLETE), reuse it. No second job is created.
#      (Tags are read with describe-classification-job; list summaries have none.)
#   2. Otherwise create one with a fixed --client-token and explicit
#      --sampling-percentage 100, plus --custom-data-identifier-ids when
#      CUSTOM_IDENTIFIER_IDS is set.
#   3. Read the job back and fail (without touching SSM) unless it has the
#      requested name and exactly the requested custom data identifiers. This is
#      what catches a reused client token: Macie answers a repeated token with the
#      EARLIER job, which would otherwise be registered as if it were the new one.
#   4. If SSM_PARAM already holds a different, real job ID, record it first in
#      BASELINE_SSM_PARAM (never overwriting a different baseline), so the earlier
#      job's ID is not lost.
#   5. Write the job ID to the SSM parameter SSM_PARAM (the Lambda requires the
#      event jobId to equal it). Re-running just re-asserts the same value.
# cancel: cancels RUNNING/PAUSED/USER_PAUSED/IDLE jobs only. A COMPLETE (or
#   already cancelled) job is left alone; nothing active is a successful no-op.
#
# Required env: ACTION (create|cancel) RAW_BUCKET ACCOUNT_ID AWS_REGION
#               TAG_PROJECT TAG_STACK, and JOB_NAME or JOB_NAME_OVERRIDE
# create also: CLIENT_TOKEN SSM_PARAM BASELINE_SSM_PARAM
# Optional:    JOB_NAME_OVERRIDE (wins over JOB_NAME)
#              CUSTOM_IDENTIFIER_IDS (comma-separated custom data identifier IDs)
#              JOB_ID_PLACEHOLDER (value meaning "no job registered";
#                                  default PLACEHOLDER-NOT-SET)
set -euo pipefail

JOB_NAME="${JOB_NAME_OVERRIDE:-${JOB_NAME:-}}"
: "${ACTION:?}" "${JOB_NAME:?JOB_NAME or JOB_NAME_OVERRIDE}" "${RAW_BUCKET:?}" "${ACCOUNT_ID:?}" "${AWS_REGION:?}" "${TAG_STACK:?}"
JOB_ID_PLACEHOLDER="${JOB_ID_PLACEHOLDER:-PLACEHOLDER-NOT-SET}"

# ListClassificationJobs summaries carry no tags, so tags cannot be filtered
# there. List candidates by name (EQ) and status predicate, then confirm each with
# DescribeClassificationJob and keep only jobs tagged stack=TAG_STACK.
candidate_ids() { # $1 = JMESPath status predicate
  aws macie2 list-classification-jobs \
    --filter-criteria "{\"includes\":[{\"comparator\":\"EQ\",\"key\":\"name\",\"values\":[\"${JOB_NAME}\"]}]}" \
    --query "items[?($1)].jobId" \
    --output text | tr '\t' '\n' | grep -v '^None$' || true
}

jobs_by_name() { # $1 = JMESPath status predicate; prints ids of this stack's jobs
  local id tag
  for id in $(candidate_ids "$1"); do
    tag="$(aws macie2 describe-classification-job --job-id "$id" --query 'tags.stack' --output text)"
    if [ "$tag" = "$TAG_STACK" ]; then
      echo "$id"
    fi
  done
}

ensure_discovery_disabled() {
  local before after
  before="$(aws macie2 get-automated-discovery-configuration --query status --output text)"
  echo "automated discovery status before: ${before}"
  if [ "$before" != "DISABLED" ]; then
    aws macie2 update-automated-discovery-configuration --status DISABLED
  fi
  after="$(aws macie2 get-automated-discovery-configuration --query status --output text)"
  echo "automated discovery status after: ${after}"
  if [ "$after" != "DISABLED" ]; then
    echo "automated discovery did not read back DISABLED; not creating a job" >&2
    exit 1
  fi
}

# Print an SSM parameter's value, or nothing if it does not exist. Any other
# failure (access denied, throttling) aborts rather than reading as "absent".
ssm_value() { # $1 = parameter name
  local out rc=0
  out="$(aws ssm get-parameter --name "$1" --query Parameter.Value --output text 2>&1)" || rc=$?
  if [ "$rc" -eq 0 ]; then
    printf '%s' "$out"
  elif grep -q ParameterNotFound <<<"$out"; then
    return 0
  else
    echo "cannot read SSM parameter $1: $out" >&2
    return 1
  fi
}

case "$ACTION" in
  create)
    : "${CLIENT_TOKEN:?}" "${SSM_PARAM:?}" "${TAG_PROJECT:?}" "${BASELINE_SSM_PARAM:?}"
    ensure_discovery_disabled
    custom_ids="${CUSTOM_IDENTIFIER_IDS:-}"
    custom_args=()
    if [ -n "$custom_ids" ]; then
      IFS=',' read -r -a custom_arr <<<"$custom_ids"
      custom_args=(--custom-data-identifier-ids "${custom_arr[@]}")
    fi
    existing="$(jobs_by_name "jobStatus!='CANCELLED'")"
    if [ "$(printf '%s' "$existing" | grep -c .)" -gt 1 ]; then
      echo "more than one job named ${JOB_NAME} tagged stack=${TAG_STACK}: ${existing}; resolve manually" >&2
      exit 1
    fi
    if [ -n "$existing" ]; then
      job_id="$existing"
      echo "job ${job_id} already exists (name=${JOB_NAME}, stack=${TAG_STACK}); not creating another"
    else
      job_id="$(aws macie2 create-classification-job \
        --job-type ONE_TIME \
        --name "$JOB_NAME" \
        --managed-data-identifier-selector ALL \
        --sampling-percentage 100 \
        --s3-job-definition "{\"bucketDefinitions\":[{\"accountId\":\"${ACCOUNT_ID}\",\"buckets\":[\"${RAW_BUCKET}\"]}]}" \
        --tags "project=${TAG_PROJECT},stack=${TAG_STACK}" \
        --client-token "$CLIENT_TOKEN" \
        "${custom_args[@]}" \
        --query jobId --output text)"
      echo "created job ${job_id}"
    fi
    read -r selector sampling status name < <(aws macie2 describe-classification-job --job-id "$job_id" \
      --query '[managedDataIdentifierSelector, samplingPercentage, jobStatus, name]' --output text)
    actual_custom="$(aws macie2 describe-classification-job --job-id "$job_id" \
      --query 'join(`,`, sort(customDataIdentifierIds || `[]`))' --output text)"
    want_custom="$(printf '%s' "$custom_ids" | tr ',' '\n' | grep . | sort | paste -sd, - || true)"
    echo "job ${job_id}: name=${name} managedDataIdentifierSelector=${selector} samplingPercentage=${sampling} jobStatus=${status} customDataIdentifiers=$(printf '%s' "$actual_custom" | tr ',' '\n' | grep -c . || true)"
    if [ "$status" = "CANCELLED" ]; then
      echo "job ${job_id} is CANCELLED (fixed client token reused after a cancelled job); bump the token in macie_job_token" >&2
      exit 1
    fi
    if [ "$selector" != "ALL" ] || [ "$sampling" != "100" ]; then
      aws macie2 update-classification-job --job-id "$job_id" --job-status CANCELLED || true
      echo "job does not report selector ALL / sampling 100; cancelled" >&2
      exit 1
    fi
    # Not cancelled on purpose: a mismatch here usually means Macie returned an
    # EARLIER job for a reused client token, and that job must be left alone.
    if [ "$name" != "$JOB_NAME" ]; then
      echo "job ${job_id} is named ${name}, not ${JOB_NAME}: client token reused? Use a token not used before. SSM untouched." >&2
      exit 1
    fi
    if [ "$actual_custom" != "$want_custom" ]; then
      echo "job ${job_id} custom data identifiers do not match the requested set (job has $(printf '%s' "$actual_custom" | tr ',' '\n' | grep -c . || true), requested $(printf '%s' "$want_custom" | tr ',' '\n' | grep -c . || true)). SSM untouched." >&2
      exit 1
    fi
    current="$(ssm_value "$SSM_PARAM")"
    if [ -n "$current" ] && [ "$current" != "$JOB_ID_PLACEHOLDER" ] && [ "$current" != "$job_id" ]; then
      baseline="$(ssm_value "$BASELINE_SSM_PARAM")"
      if [ -z "$baseline" ]; then
        # No --overwrite: if another writer set it meanwhile this fails rather than clobbers.
        aws ssm put-parameter --name "$BASELINE_SSM_PARAM" --value "$current" --type String >/dev/null
        echo "recorded previous job ${current} in SSM parameter ${BASELINE_SSM_PARAM}"
      elif [ "$baseline" = "$current" ]; then
        echo "baseline ${BASELINE_SSM_PARAM} already holds ${current}"
      else
        echo "${BASELINE_SSM_PARAM} already holds a different job (${baseline}) than ${SSM_PARAM} (${current}); resolve manually. SSM untouched." >&2
        exit 1
      fi
    fi
    aws ssm put-parameter --name "$SSM_PARAM" --value "$job_id" --type String --overwrite >/dev/null
    echo "wrote ${job_id} to SSM parameter ${SSM_PARAM}"
    ;;
  cancel)
    ids="$(jobs_by_name "jobStatus=='RUNNING'||jobStatus=='PAUSED'||jobStatus=='USER_PAUSED'||jobStatus=='IDLE'")"
    if [ -z "$ids" ]; then
      echo "no active job named ${JOB_NAME} (stack=${TAG_STACK}); nothing to cancel"
      exit 0
    fi
    for id in $ids; do
      aws macie2 update-classification-job --job-id "$id" --job-status CANCELLED \
        && echo "cancelled ${id}" || echo "could not cancel ${id} (continuing)" >&2
    done
    ;;
  *) echo "unknown ACTION $ACTION" >&2; exit 2 ;;
esac
