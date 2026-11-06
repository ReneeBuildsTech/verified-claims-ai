provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region

  # The google provider's equivalent of AWS default_tags.
  default_labels = {
    project = var.project
    phase   = var.phase
    ttl     = var.ttl
  }
}
