data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id

  raw_bucket     = "${var.project}-raw-${local.account_id}"
  cleared_bucket = "${var.project}-cleared-${local.account_id}"
  results_bucket = "${var.project}-macie-results-${local.account_id}"

  results_prefix = "discovery-results/"
  macie_job_name = "${var.project}-raw-scan"
  job_tag_key    = "stack"
  job_tag_value  = "ai"

  # Macie writes job events to this log group (created automatically if absent).
  # Source: https://docs.aws.amazon.com/macie/latest/user/discovery-jobs-monitor-cw-logs-configure.html
  macie_log_group = "/aws/macie/classificationjobs"
}
