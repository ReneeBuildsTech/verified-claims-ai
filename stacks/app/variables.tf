variable "project" {
  description = "Project name, applied as the project default tag."
  type        = string
  default     = "verified-claims-ai"
}

variable "phase" {
  description = "Build phase, applied as the phase default tag."
  type        = string
  default     = "scaffold"
}

variable "ttl" {
  description = "Time-to-live for resources, applied as the ttl default tag."
  type        = string
  default     = "8h"
}

variable "aws_region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "us-east-1"
}

variable "nat_mode" {
  description = "NAT strategy for private subnets (for example: none, single, per_az)."
  type        = string
  default     = "single"
}

variable "ha_mode" {
  description = "Whether to provision highly available (multi-AZ) data resources."
  type        = bool
  default     = false
}

variable "task_count" {
  description = "Number of compute tasks to run."
  type        = number
  default     = 1
}
