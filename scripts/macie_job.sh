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
#   1. If a non-cancelled job named JOB_NAME tagged stack=TAG_STACK already exists
#      (any status, including COMPLETE), reuse it. No second job is created.
#      (Tags are read with describe-classification-job; list summaries have none.)
#   2. Otherwise create one with a fixed --client-token and explicit
#      --sampling-percentage 100.
#   3. Write the job ID to the SSM parameter SSM_PARAM (the Lambda requires the
#      event jobId to equal it). Re-running just re-asserts the same value.
# cancel: cancels RUNNING/PAUSED/USER_PAUSED/IDLE jobs only. A COMPLETE (or
#   already cancelled) job is left alone; nothing active is a successful no-op.
#
# Required env: ACTION (create|cancel) JOB_NAME RAW_BUCKET ACCOUNT_ID AWS_REGION
#               TAG_PROJECT TAG_STACK
# create also: CLIENT_TOKEN SSM_PARAM
set -euo pipefail

: "${ACTION:?}" "${JOB_NAME:?}" "${RAW_BUCKET:?}" "${ACCOUNT_ID:?}" "${AWS_REGION:?}" "${TAG_STACK:?}"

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

case "$ACTION" in
  create)
    : "${CLIENT_TOKEN:?}" "${SSM_PARAM:?}" "${TAG_PROJECT:?}"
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
        --query jobId --output text)"
      echo "created job ${job_id}"
    fi
    read -r selector sampling status < <(aws macie2 describe-classification-job --job-id "$job_id" \
      --query '[managedDataIdentifierSelector, samplingPercentage, jobStatus]' --output text)
    echo "job ${job_id}: managedDataIdentifierSelector=${selector} samplingPercentage=${sampling} jobStatus=${status}"
    if [ "$status" = "CANCELLED" ]; then
      echo "job ${job_id} is CANCELLED (fixed client token reused after a cancelled job); bump the token in macie_job_token" >&2
      exit 1
    fi
    if [ "$selector" != "ALL" ] || [ "$sampling" != "100" ]; then
      aws macie2 update-classification-job --job-id "$job_id" --job-status CANCELLED || true
      echo "job does not report selector ALL / sampling 100; cancelled" >&2
      exit 1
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
