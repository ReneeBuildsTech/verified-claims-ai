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
