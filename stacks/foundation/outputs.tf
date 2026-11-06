output "state_bucket" {
  description = "Terraform state bucket name."
  value       = aws_s3_bucket.state.id
}

output "ecr_repository_url" {
  description = "ECR repository URL."
  value       = aws_ecr_repository.app.repository_url
}

output "deploy_role_arn" {
  description = "ARN of the GitHub Actions deploy role."
  value       = aws_iam_role.deploy.arn
}

output "github_oidc_provider_arn" {
  description = "ARN of the existing GitHub OIDC provider."
  value       = data.aws_iam_openid_connect_provider.github.arn
}

output "access_analyzer_arn" {
  description = "ARN of the external access analyzer."
  value       = aws_accessanalyzer_analyzer.external.arn
}

output "budget_topic_arn" {
  description = "ARN of the budget alert SNS topic."
  value       = aws_sns_topic.budget_alerts.arn
}
