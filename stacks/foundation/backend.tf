# S3 backend with native locking (no DynamoDB). The bucket is created by this
# stack; supply its name at init time so the account ID stays out of the repo:
#   terraform init -backend-config="bucket=verified-claims-ai-tfstate-<account-id>"
terraform {
  backend "s3" {
    key          = "foundation/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
