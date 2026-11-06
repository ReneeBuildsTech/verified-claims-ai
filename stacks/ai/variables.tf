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
  description = "When false (default) the Lambda runs every guard and logs raw/flagged/would-copy counts and its decision, but copies nothing. Set true only after the finding/result field paths are validated against real Macie output."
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
