data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id

  raw_bucket     = "${var.project}-raw-${local.account_id}"
  cleared_bucket = "${var.project}-cleared-${local.account_id}"
  results_bucket = "${var.project}-macie-results-${local.account_id}"

  results_prefix = "discovery-results/"
  # Job 2: managed + custom identifiers. Job 1 (the managed-only baseline) was named
  # "${var.project}-raw-scan"; a new name keeps the two apart in list-classification-jobs.
  macie_job_name = "${var.project}-raw-scan-custom"
  job_tag_value  = "ai" # stack=ai tag on the Macie job; used by scripts/macie_job.sh

  # Fixed idempotency token for create-classification-job. If a job created with
  # it is ever cancelled, bump the suffix to allow a fresh job. NEVER reuse a token:
  # Macie answers a repeated token with the EARLIER job (v1 belongs to job 1, the
  # managed-only baseline), and macie_job.sh refuses to register that as job 2.
  macie_job_token = "${var.project}-raw-scan-v2"

  # SSM parameter holding the Macie job ID. Terraform creates it with a
  # placeholder; scripts/macie_job.sh writes the real ID; the Lambda requires
  # the event jobId to equal it.
  job_id_param = "/${var.project}/ai/macie-job-id"
  # macie_job.sh copies the previously registered job ID here before it re-registers
  # job_id_param, so the managed-only job's ID is not lost. Created by the script.
  job_id_baseline_param = "/${var.project}/ai/macie-job-id-baseline-managed-only"
  job_id_placeholder    = "PLACEHOLDER-NOT-SET"

  # ARNs built from names (not resource attributes) so the Lambda role policy is
  # known at plan time. The only value unknown until apply is the KMS key ARN.
  lambda_name          = "${var.project}-raw-to-cleared"
  raw_arn              = "arn:aws:s3:::${local.raw_bucket}"
  cleared_arn          = "arn:aws:s3:::${local.cleared_bucket}"
  results_arn          = "arn:aws:s3:::${local.results_bucket}"
  macie_log_group_arn  = "arn:aws:logs:${var.aws_region}:${local.account_id}:log-group:/aws/macie/classificationjobs"
  lambda_log_group_arn = "arn:aws:logs:${var.aws_region}:${local.account_id}:log-group:/aws/lambda/${var.project}-raw-to-cleared"
  job_id_param_arn     = "arn:aws:ssm:${var.aws_region}:${local.account_id}:parameter${local.job_id_param}"

  # Macie writes job events to this log group (created automatically if absent).
  # Source: https://docs.aws.amazon.com/macie/latest/user/discovery-jobs-monitor-cw-logs-configure.html
  macie_log_group = "/aws/macie/classificationjobs"
}
