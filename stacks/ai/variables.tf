variable "project" {
  description = "Project name, applied as the project default tag."
  type        = string
  default     = "verified-claims-ai"
}

variable "phase" {
  description = "Build phase, applied as the phase default tag."
  type        = string
  default     = "ai-data-macie"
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

variable "run_macie_job" {
  description = "Create and start the one-time Macie classification job against the raw bucket. Leave false until the raw bucket is populated."
  type        = bool
  default     = false
}

variable "copy_enabled" {
  description = "When false (default) the Lambda runs every guard and logs raw/flagged/would-copy counts and its decision, but copies nothing. When true it copies unflagged objects once every guard passes. The finding/result field paths were validated against real Macie output (job 2 dry run, then a real copy run; ADR 0003 and docs/evidence/phase1-macie-detection.md). A copy is still exposed to the scan-to-copy gap (ADR 0003)."
  type        = bool
  default     = false
}

variable "macie_status" {
  description = "Macie session status. ENABLED, or PAUSED to suspend Macie in place without disabling it."
  type        = string
  default     = "ENABLED"

  validation {
    condition     = contains(["ENABLED", "PAUSED"], var.macie_status)
    error_message = "macie_status must be ENABLED or PAUSED."
  }
}

# ---- Phase 1: knowledge base, guardrail, invocation logging ----

variable "kb_phase" {
  description = "Value of the phase tag on the knowledge base resources. Set per resource (it overrides the provider default phase), so the existing resources' tags do not change."
  type        = string
  default     = "ai-kb-guardrail"
}

variable "bedrock_model_id" {
  description = "Generation model: a US inference profile ID. The IAM policies allow the profile and the foundation-model ARNs it routes to, read from the live profile."
  type        = string
  default     = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
}

variable "embedding_model_id" {
  description = "Embedding model for the knowledge base."
  type        = string
  default     = "amazon.titan-embed-text-v2:0"
}

variable "embedding_dimensions" {
  description = "Vector dimensions. The S3 Vectors index and the knowledge base's embedding configuration both use this. Titan Text V2 supports 256, 512 and 1024."
  type        = number
  default     = 1024

  validation {
    condition     = contains([256, 512, 1024], var.embedding_dimensions)
    error_message = "embedding_dimensions must be 256, 512 or 1024 for Titan Text Embeddings V2."
  }
}

variable "invocation_log_retention_days" {
  description = "Retention for the Bedrock model invocation log group (a valid CloudWatch Logs retention value)."
  type        = number
  default     = 14

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.invocation_log_retention_days)
    error_message = "invocation_log_retention_days must be a valid CloudWatch Logs retention value."
  }
}

variable "enable_invocation_logging" {
  description = "Create the invocation log group, delivery role and the account-wide Bedrock model invocation logging configuration for this Region. The configuration is account-wide per Region: apply refuses to proceed if one already exists (scripts/check_bedrock_logging.sh). Set true in a local-only tfvars file."
  type        = bool
  default     = false
}

variable "kb_query_principal_arns" {
  description = "IAM principal ARNs allowed to assume the kb-query, kb-query-property and kb-query-auto roles. No default: set in a local-only tfvars file."
  type        = list(string)

  validation {
    condition     = length(var.kb_query_principal_arns) > 0
    error_message = "kb_query_principal_arns must list at least one principal."
  }
}

variable "kb_ingest_principal_arns" {
  description = "IAM principal ARNs allowed to assume the kb-ingest and kb-tag roles. No default: set in a local-only tfvars file."
  type        = list(string)

  validation {
    condition     = length(var.kb_ingest_principal_arns) > 0
    error_message = "kb_ingest_principal_arns must list at least one principal."
  }
}

variable "kb_trust_pin_id" {
  description = "Knowledge base ID to pin the KB service role's aws:SourceArn trust condition to. The KB's ID is unknown until it exists and the KB needs the role first, so the first apply trusts knowledge-base/* in this account and Region; after that apply, set this (local-only tfvars) and apply again to pin the trust to the one KB."
  type        = string
  default     = ""
}
