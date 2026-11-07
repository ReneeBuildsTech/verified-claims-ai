# ---- Bedrock model invocation logging (account-wide, per Region) ----
# The logging configuration is a single account-wide setting per Region:
# PutModelInvocationLoggingConfiguration REPLACES whatever is there. Everything
# below is behind var.enable_invocation_logging, and the configuration cannot be
# created until terraform_data.logging_guard has confirmed none exists
# (scripts/check_bedrock_logging.sh, run on the first apply only). If the guard
# fails, apply stops before anything is replaced.
#
# Text delivery only. Image, embedding and video delivery are off.
# Invocation logs hold the original, unmasked prompt and response text, whatever
# the guardrail did to it.

locals {
  invocation_log_group = "/aws/bedrock/${var.project}-invocations"
}

resource "aws_cloudwatch_log_group" "bedrock_invocations" {
  count = var.enable_invocation_logging ? 1 : 0

  name              = local.invocation_log_group
  retention_in_days = var.invocation_log_retention_days
  tags              = local.kb_tags
}

data "aws_iam_policy_document" "bedrock_logging_trust" {
  count = var.enable_invocation_logging ? 1 : 0

  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["bedrock.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:bedrock:${var.aws_region}:${local.account_id}:*"]
    }
  }
}

resource "aws_iam_role" "bedrock_logging" {
  count = var.enable_invocation_logging ? 1 : 0

  name               = "${var.project}-bedrock-logging"
  assume_role_policy = data.aws_iam_policy_document.bedrock_logging_trust[0].json
  tags               = local.kb_tags
}

data "aws_iam_policy_document" "bedrock_logging" {
  count = var.enable_invocation_logging ? 1 : 0

  statement {
    sid       = "WriteInvocationLogStream"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.bedrock_invocations[0].arn}:log-stream:aws/bedrock/modelinvocations"]
  }
}

resource "aws_iam_role_policy" "bedrock_logging" {
  count = var.enable_invocation_logging ? 1 : 0

  name   = "bedrock-logging"
  role   = aws_iam_role.bedrock_logging[0].id
  policy = data.aws_iam_policy_document.bedrock_logging[0].json
}

resource "terraform_data" "logging_guard" {
  count = var.enable_invocation_logging ? 1 : 0

  triggers_replace = [var.aws_region]

  provisioner "local-exec" {
    command = "${path.module}/../../scripts/check_bedrock_logging.sh"
    environment = {
      AWS_REGION = var.aws_region
    }
  }
}

resource "aws_bedrock_model_invocation_logging_configuration" "this" {
  count = var.enable_invocation_logging ? 1 : 0

  logging_config {
    text_data_delivery_enabled      = true
    image_data_delivery_enabled     = false
    embedding_data_delivery_enabled = false
    video_data_delivery_enabled     = false

    cloudwatch_config {
      log_group_name = aws_cloudwatch_log_group.bedrock_invocations[0].name
      role_arn       = aws_iam_role.bedrock_logging[0].arn
    }
  }

  depends_on = [
    terraform_data.logging_guard,
    aws_iam_role_policy.bedrock_logging,
  ]
}
