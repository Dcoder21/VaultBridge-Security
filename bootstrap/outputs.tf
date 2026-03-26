# =============================================================================
# Bootstrap Outputs
# Copy these values into infra/backend.tf and infra/terraform.tfvars
# =============================================================================

output "state_bucket_name" {
  description = "S3 bucket name for Terraform remote state — copy into infra/backend.tf"
  value       = aws_s3_bucket.terraform_state.id
}

output "state_bucket_arn" {
  description = "S3 bucket ARN — used in the Terraform IAM policy in infra/iam.tf"
  value       = aws_s3_bucket.terraform_state.arn
}

output "dynamodb_table_name" {
  description = "DynamoDB table name for state locking — copy into infra/backend.tf"
  value       = aws_dynamodb_table.terraform_lock.name
}

output "dynamodb_table_arn" {
  description = "DynamoDB table ARN — used in the Terraform IAM policy in infra/iam.tf"
  value       = aws_dynamodb_table.terraform_lock.arn
}
