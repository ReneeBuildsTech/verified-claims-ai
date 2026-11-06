output "raw_bucket" {
  description = "Raw claims bucket."
  value       = aws_s3_bucket.raw.id
}

output "cleared_bucket" {
  description = "Cleared claims bucket."
  value       = aws_s3_bucket.cleared.id
}

output "results_bucket" {
  description = "Macie sensitive data discovery results bucket."
  value       = aws_s3_bucket.results.id
}

output "results_kms_key_arn" {
  description = "KMS key encrypting discovery results."
  value       = aws_kms_key.results.arn
}

output "macie_log_group" {
  description = "Macie job event log group."
  value       = aws_cloudwatch_log_group.macie_jobs.name
}

output "lambda_function_name" {
  description = "Raw-to-cleared Lambda."
  value       = aws_lambda_function.raw_to_cleared.function_name
}

output "lambda_role_arn" {
  description = "Raw-to-cleared Lambda execution role."
  value       = aws_iam_role.lambda.arn
}
