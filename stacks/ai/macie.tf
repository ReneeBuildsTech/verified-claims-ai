# ---- Macie account ----
# prevent_destroy: `terraform destroy` (or any plan that would remove this
# resource) fails instead of disabling Macie. To suspend Macie without disabling
# it, set macie_status = "PAUSED" (an in-place update, not a destroy).
resource "aws_macie2_account" "this" {
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  status                       = var.macie_status

  lifecycle {
    prevent_destroy = true
  }
}

# Automated sensitive data discovery stays OFF. The AWS provider has no resource
# for it, so this verifies (and if necessary disables) it via the API.
resource "terraform_data" "automated_discovery_off" {
  triggers_replace = [aws_macie2_account.this.id]

  provisioner "local-exec" {
    command     = "${path.module}/../../scripts/macie_automated_discovery_off.sh"
    environment = { AWS_REGION = var.aws_region }
  }
}

# ---- KMS key for the discovery results repository ----
data "aws_iam_policy_document" "results_key" {
  statement {
    sid       = "EnableIamPolicies"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${local.account_id}:root"]
    }
  }

  # Statement from the AWS docs:
  # https://docs.aws.amazon.com/macie/latest/user/discovery-results-repository-s3.html
  statement {
    sid       = "AllowMacieToUseTheKey"
    actions   = ["kms:GenerateDataKey", "kms:Encrypt"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["macie.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values = [
        "arn:aws:macie2:${var.aws_region}:${local.account_id}:export-configuration:*",
        "arn:aws:macie2:${var.aws_region}:${local.account_id}:classification-job/*",
      ]
    }
  }
}

resource "aws_kms_key" "results" {
  description             = "Encrypts Macie sensitive data discovery results"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.results_key.json
}

resource "aws_kms_alias" "results" {
  name          = "alias/${var.project}-macie-results"
  target_key_id = aws_kms_key.results.key_id
}

# ---- Discovery results repository ----
# Read-only pre-check: refuses to proceed if a repository is already configured,
# because PutClassificationExportConfiguration would overwrite it.
resource "terraform_data" "export_config_guard" {
  triggers_replace = [aws_macie2_account.this.id]

  # Ordering: Macie account -> automated discovery verified DISABLED -> everything
  # else Macie-related. If discovery does not read back DISABLED the apply fails
  # here and nothing downstream (results repository, job) is created.
  depends_on = [terraform_data.automated_discovery_off]

  provisioner "local-exec" {
    command     = "${path.module}/../../scripts/macie_export_guard.sh"
    environment = { AWS_REGION = var.aws_region }
  }
}

resource "aws_macie2_classification_export_configuration" "this" {
  s3_destination {
    bucket_name = aws_s3_bucket.results.id
    key_prefix  = local.results_prefix
    kms_key_arn = aws_kms_key.results.arn
  }

  depends_on = [
    terraform_data.export_config_guard,
    aws_s3_bucket_policy.results,
    aws_s3_bucket_server_side_encryption_configuration.results,
  ]
}

# ---- Job ID registry ----
# Created with a placeholder; scripts/macie_job.sh overwrites the value with the
# real job ID. ignore_changes keeps Terraform from reverting it.
resource "aws_ssm_parameter" "macie_job_id" {
  name  = local.job_id_param
  type  = "String"
  value = local.job_id_placeholder

  lifecycle {
    ignore_changes = [value]
  }
}

# ---- Job event log group ----
# Macie writes to this exact name and uses it if it already exists.
resource "aws_cloudwatch_log_group" "macie_jobs" {
  name              = local.macie_log_group
  retention_in_days = 30
}

# ---- The Macie job (behind var.run_macie_job) ----
# Created by scripts/macie_job.sh so that managedDataIdentifierSelector is set
# explicitly to ALL (the provider cannot set it; the API default is RECOMMENDED).
#
# triggers_replace: a terraform_data resource only runs its create provisioner when
# it is created. Without this, a job already recorded in state would never be
# re-run when the job name, client token or custom identifiers change; with it,
# any such change replaces the resource: the destroy provisioner runs `cancel`
# (a no-op for a COMPLETE job) and the create provisioner creates the new job.
resource "terraform_data" "macie_job" {
  count = var.run_macie_job ? 1 : 0

  triggers_replace = [
    local.macie_job_name,
    local.macie_job_token,
    aws_macie2_custom_data_identifier.routing_number.id,
    aws_macie2_custom_data_identifier.commercial_member_id.id,
  ]

  input = {
    job_name     = local.macie_job_name
    raw_bucket   = local.raw_bucket
    account_id   = local.account_id
    region       = var.aws_region
    project      = var.project
    stack        = local.job_tag_value
    client_token = local.macie_job_token
    ssm_param    = local.job_id_param
    baseline_ssm = local.job_id_baseline_param
    placeholder  = local.job_id_placeholder
    custom_ids = join(",", [
      aws_macie2_custom_data_identifier.routing_number.id,
      aws_macie2_custom_data_identifier.commercial_member_id.id,
    ])
  }

  provisioner "local-exec" {
    command = "${path.module}/../../scripts/macie_job.sh"
    environment = {
      ACTION       = "create"
      JOB_NAME     = self.input.job_name
      RAW_BUCKET   = self.input.raw_bucket
      ACCOUNT_ID   = self.input.account_id
      AWS_REGION   = self.input.region
      TAG_PROJECT  = self.input.project
      TAG_STACK    = self.input.stack
      CLIENT_TOKEN = self.input.client_token
      SSM_PARAM    = self.input.ssm_param

      BASELINE_SSM_PARAM    = self.input.baseline_ssm
      JOB_ID_PLACEHOLDER    = self.input.placeholder
      CUSTOM_IDENTIFIER_IDS = self.input.custom_ids
    }
  }

  # Setting run_macie_job back to false cancels any still-active job.
  provisioner "local-exec" {
    when    = destroy
    command = "${path.module}/../../scripts/macie_job.sh"
    environment = {
      ACTION      = "cancel"
      JOB_NAME    = self.input.job_name
      RAW_BUCKET  = self.input.raw_bucket
      ACCOUNT_ID  = self.input.account_id
      AWS_REGION  = self.input.region
      TAG_PROJECT = self.input.project
      TAG_STACK   = self.input.stack
    }
  }

  depends_on = [
    aws_macie2_classification_export_configuration.this,
    terraform_data.automated_discovery_off,
    aws_cloudwatch_log_group.macie_jobs,
    aws_lambda_permission.macie_logs,
    aws_cloudwatch_log_subscription_filter.job_completed,
    aws_s3_bucket.raw,
    aws_s3_bucket_policy.raw,
    aws_s3_bucket_server_side_encryption_configuration.raw,
    aws_ssm_parameter.macie_job_id,
  ]
}
