variable "project" {
  description = "Project name, applied as the project default tag."
  type        = string
  default     = "verified-claims-ai"
}

variable "phase" {
  description = "Build phase, applied as the phase default tag."
  type        = string
  default     = "foundation"
}

variable "ttl" {
  description = "Time-to-live for resources, applied as the ttl default tag."
  type        = string
  default     = "persistent"
}

variable "aws_region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "us-east-1"
}

variable "github_repo" {
  description = "GitHub repository (owner/name) allowed to assume the deploy role."
  type        = string
  default     = "ReneeBuildsTech/verified-claims-ai"
}

variable "budget_limit_usd" {
  description = "Monthly cost budget in USD."
  type        = number
  default     = 25
}

variable "budget_alert_email" {
  description = "Email address subscribed to the budget alert SNS topic. Set in a gitignored tfvars file."
  type        = string
  sensitive   = true
}
