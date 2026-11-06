# S3 backend with native locking (no DynamoDB), same bucket as foundation.
# Supply the bucket name at init time so the account ID stays out of the repo:
#   terraform init -backend-config="bucket=verified-claims-ai-tfstate-<account-id>"
terraform {
  backend "s3" {
    key          = "ai/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
