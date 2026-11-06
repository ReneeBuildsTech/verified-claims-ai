#!/usr/bin/env bash
# Create or cancel the one-time Macie classification job for the raw bucket.
#
# Why a script and not aws_macie2_classification_job: the AWS provider (6.72.0)
# has no managed_data_identifier_selector argument, and the API default when the
# selector is omitted is RECOMMENDED, not ALL. This script sets it explicitly:
#   --managed-data-identifier-selector ALL
# and fails (cancelling the job) if the job does not report ALL afterwards.
#
# Required env: ACTION (create|cancel) JOB_NAME RAW_BUCKET ACCOUNT_ID AWS_REGION
#               TAG_PROJECT TAG_STACK
set -euo pipefail

: "${ACTION:?}" "${JOB_NAME:?}" "${RAW_BUCKET:?}" "${ACCOUNT_ID:?}" "${AWS_REGION:?}"

active_jobs() {
  aws macie2 list-classification-jobs \
    --filter-criteria "{\"includes\":[{\"comparator\":\"EQ\",\"key\":\"name\",\"values\":[\"${JOB_NAME}\"]}]}" \
    --query "items[?jobStatus=='RUNNING'||jobStatus=='PAUSED'||jobStatus=='IDLE'].jobId" \
    --output text
}

case "$ACTION" in
  create)
    existing="$(active_jobs)"
    if [ -n "$existing" ] && [ "$existing" != "None" ]; then
      echo "active job(s) named ${JOB_NAME} already exist: ${existing}; not creating another" >&2
      exit 1
    fi
    job_id="$(aws macie2 create-classification-job \
      --job-type ONE_TIME \
      --name "$JOB_NAME" \
      --managed-data-identifier-selector ALL \
      --sampling-percentage 100 \
      --s3-job-definition "{\"bucketDefinitions\":[{\"accountId\":\"${ACCOUNT_ID}\",\"buckets\":[\"${RAW_BUCKET}\"]}]}" \
      --tags "project=${TAG_PROJECT},stack=${TAG_STACK}" \
      --client-token "$(python3 -c 'import uuid;print(uuid.uuid4())')" \
      --query jobId --output text)"
    selector="$(aws macie2 describe-classification-job --job-id "$job_id" \
      --query managedDataIdentifierSelector --output text)"
    echo "created job ${job_id}; managedDataIdentifierSelector=${selector}"
    if [ "$selector" != "ALL" ]; then
      aws macie2 update-classification-job --job-id "$job_id" --job-status CANCELLED
      echo "selector is not ALL; job cancelled" >&2
      exit 1
    fi
    ;;
  cancel)
    # Best effort: only RUNNING/PAUSED/IDLE jobs can be cancelled; completed jobs are history.
    for id in $(active_jobs); do
      [ "$id" = "None" ] && continue
      aws macie2 update-classification-job --job-id "$id" --job-status CANCELLED || true
      echo "cancelled ${id}"
    done
    ;;
  *) echo "unknown ACTION $ACTION" >&2; exit 2 ;;
esac
