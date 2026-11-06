variable "project" {
  description = "Project name, applied as the project default label."
  type        = string
  default     = "verified-claims-ai"
}

variable "phase" {
  description = "Build phase, applied as the phase default label."
  type        = string
  default     = "scaffold"
}

variable "ttl" {
  description = "Time-to-live for resources, applied as the ttl default label."
  type        = string
  default     = "8h"
}

variable "gcp_project_id" {
  description = "GCP project ID to deploy into."
  type        = string
  default     = null
}

variable "gcp_region" {
  description = "GCP region to deploy into."
  type        = string
  default     = "us-central1"
}
