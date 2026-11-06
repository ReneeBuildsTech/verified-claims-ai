# Raw -> cleared copier. Triggered by a CloudWatch Logs subscription filter on the
# Macie job-event log group (EventBridge carries findings, not job completion).
# Guards live in lambda/handler.py; this file defines the function, trigger and role.

data "archive_file" "lambda" {
  type        = "zip"
  source_file = "${path.module}/lambda/handler.py"
  output_path = "${path.module}/.terraform/raw-to-cleared.zip"
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.project}-raw-to-cleared"
  retention_in_days = 14
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${var.project}-raw-to-cleared"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

data "aws_iam_policy_document" "lambda" {
  statement {
    sid       = "OwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }

  statement {
    sid       = "ReadMacieJobLog"
    actions   = ["logs:FilterLogEvents"]
    resources = [aws_cloudwatch_log_group.macie_jobs.arn, "${aws_cloudwatch_log_group.macie_jobs.arn}:*"]
  }

  statement {
    sid       = "DescribeMacieJob"
    actions   = ["macie2:DescribeClassificationJob"]
    resources = ["arn:aws:macie2:${var.aws_region}:${local.account_id}:classification-job/*"]
  }

  # Macie findings APIs do not support resource-level permissions.
  statement {
    sid       = "ReadMacieFindings"
    actions   = ["macie2:ListFindings", "macie2:GetFindings"]
    resources = ["*"]
  }

  statement {
    sid       = "ListRawAndCleared"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.raw.arn, aws_s3_bucket.cleared.arn]
  }

  statement {
    sid       = "ReadRaw"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.raw.arn}/*"]
  }

  statement {
    sid       = "WriteCleared"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.cleared.arn}/*"]
  }

  statement {
    sid       = "ListResults"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.results.arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["${local.results_prefix}*"]
    }
  }

  statement {
    sid       = "ReadResults"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.results.arn}/${local.results_prefix}*"]
  }

  statement {
    sid       = "DecryptResults"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.results.arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.aws_region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "raw-to-cleared"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

resource "aws_lambda_function" "raw_to_cleared" {
  function_name    = "${var.project}-raw-to-cleared"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  architectures    = ["arm64"]
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 300
  memory_size      = 256

  environment {
    variables = {
      RAW_BUCKET      = aws_s3_bucket.raw.id
      CLEARED_BUCKET  = aws_s3_bucket.cleared.id
      RESULTS_BUCKET  = aws_s3_bucket.results.id
      RESULTS_PREFIX  = local.results_prefix
      MACIE_JOB_NAME  = local.macie_job_name
      MACIE_LOG_GROUP = local.macie_log_group
      ACCOUNT_ID      = local.account_id
      JOB_TAG_KEY     = local.job_tag_key
      JOB_TAG_VALUE   = local.job_tag_value
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]
}

resource "aws_lambda_permission" "macie_logs" {
  statement_id   = "AllowMacieJobLogSubscription"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.raw_to_cleared.function_name
  principal      = "logs.amazonaws.com"
  source_arn     = "${aws_cloudwatch_log_group.macie_jobs.arn}:*"
  source_account = local.account_id
}

resource "aws_cloudwatch_log_subscription_filter" "job_completed" {
  name            = "${var.project}-job-completed"
  log_group_name  = aws_cloudwatch_log_group.macie_jobs.name
  filter_pattern  = "{ $.eventType = \"JOB_COMPLETED\" }"
  destination_arn = aws_lambda_function.raw_to_cleared.arn

  depends_on = [aws_lambda_permission.macie_logs]
}
