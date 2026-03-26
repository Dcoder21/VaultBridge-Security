# =============================================================================
# VaultBridge Financial Technologies
# Bootstrap Workspace — Remote State Infrastructure
#
# PURPOSE: Creates the S3 bucket and DynamoDB table that will store and lock
# the Terraform state for the main infra/ workspace. This workspace runs
# ONCE with local state. All subsequent infrastructure work uses infra/.
#
# RUN ORDER:
#   1. terraform init
#   2. terraform fmt -recursive
#   3. tfsec .
#   4. terraform plan
#   5. terraform apply
#   (Note the S3 bucket name from outputs — needed in infra/backend.tf)
# =============================================================================

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.5"
    }
  }
}

provider "aws" {
  region = "eu-west-1"

  default_tags {
    tags = {
      Project     = "VaultBridge-IaC"
      Environment = "bootstrap"
      ManagedBy   = "Terraform"
    }
  }
}

# Random suffix to ensure globally unique S3 bucket name
resource "random_id" "suffix" {
  byte_length = 4
}

locals {
  bucket_name = "vaultbridge-tfstate-${random_id.suffix.hex}"
  table_name  = "vaultbridge-tfstate-lock"
}

# -----------------------------------------------------------------------------
# S3 Bucket — Terraform Remote State Storage
# -----------------------------------------------------------------------------
resource "aws_s3_bucket" "terraform_state" {
  bucket = local.bucket_name

  # Prevent accidental deletion of state bucket
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_versioning" "terraform_state" {
  bucket = aws_s3_bucket.terraform_state.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "terraform_state" {
  bucket = aws_s3_bucket.terraform_state.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "terraform_state" {
  bucket = aws_s3_bucket.terraform_state.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_logging" "terraform_state" {
  bucket        = aws_s3_bucket.terraform_state.id
  target_bucket = aws_s3_bucket.terraform_state.id
  target_prefix = "access-logs/"
}

# Block all ACL-based access — bucket owner enforced
resource "aws_s3_bucket_ownership_controls" "terraform_state" {
  bucket = aws_s3_bucket.terraform_state.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# -----------------------------------------------------------------------------
# DynamoDB Table — State Locking
# Prevents concurrent terraform applies from corrupting state
# -----------------------------------------------------------------------------
resource "aws_dynamodb_table" "terraform_lock" {
  name         = local.table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "LockID"

  attribute {
    name = "LockID"
    type = "S"
  }

  # Enable point-in-time recovery for the lock table
  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}
