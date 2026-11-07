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

output "custom_data_identifier_ids" {
  description = "Custom data identifier IDs for the Macie job, keyed by name."
  value = {
    routing_number       = aws_macie2_custom_data_identifier.routing_number.id
    commercial_member_id = aws_macie2_custom_data_identifier.commercial_member_id.id
  }
}

output "custom_data_identifier_ids_csv" {
  description = "Comma-separated custom data identifier IDs, as macie_job.sh's CUSTOM_IDENTIFIER_IDS expects."
  value = join(",", [
    aws_macie2_custom_data_identifier.routing_number.id,
    aws_macie2_custom_data_identifier.commercial_member_id.id,
  ])
}

output "knowledge_base_id" {
  description = "Claims knowledge base ID."
  value       = aws_bedrockagent_knowledge_base.claims.id
}

output "data_source_id" {
  description = "Cleared-bucket data source ID."
  value       = aws_bedrockagent_data_source.cleared.data_source_id
}

output "guardrail_id" {
  description = "Claims guardrail ID."
  value       = aws_bedrock_guardrail.claims.guardrail_id
}

output "guardrail_version" {
  description = "Pinned numbered guardrail version (never DRAFT)."
  value       = aws_bedrock_guardrail_version.claims.version
}

output "invocation_log_group" {
  description = "Bedrock invocation log group; null when enable_invocation_logging is false."
  value       = one(aws_cloudwatch_log_group.bedrock_invocations[*].name)
}
