# =============================================================================
# VaultBridge Financial Technologies
# Remote Backend Configuration
#
# IMPORTANT: Populate bucket and dynamodb_table with the output values
# from running terraform apply in the bootstrap/ directory.
#
# Run `terraform init` after filling in these values. Terraform will
# confirm: "Successfully configured the backend s3!"
# =============================================================================

terraform {
  backend "s3" {
    # Replace with output value: state_bucket_name from bootstrap/
    bucket = "vaultbridge-tfstate-REPLACE_ME"

    # State file path — change envs/dev to envs/staging or envs/prod
    # for other environments using the same codebase
    key = "envs/dev/terraform.tfstate"

    region = "eu-west-1"

    # Replace with output value: dynamodb_table_name from bootstrap/
    dynamodb_table = "vaultbridge-tfstate-lock"

    # Encrypt state at rest in S3
    encrypt = true
  }
}
