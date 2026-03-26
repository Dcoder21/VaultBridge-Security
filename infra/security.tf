# =============================================================================
# Security Monitoring — GuardDuty and CloudTrail
#
# This file provisions DETECTIVE security controls. Together they answer:
#   - GuardDuty : Is anything attacking or behaving anomalously RIGHT NOW?
#   - CloudTrail: WHO changed WHAT infrastructure, WHEN, and from WHERE?
#
# PREVENTIVE controls (security groups, private subnets, encryption) live in
# security_groups.tf, vpc.tf, ec2.tf, and rds.tf.
#
# Separating preventive from detective controls makes each independently
# reviewable and auditable — important for the CBN change management audit.
#
# HOW THIS MAPS TO NOVEMBER 2023:
#   GuardDuty DID work — it detected the brute-force and isolated the database.
#   The problem was that the misconfiguration reached production undetected.
#   GuardDuty is your last line of defence. tfsec + security groups are the
#   first. Both must be present.
# =============================================================================

data "aws_caller_identity" "current" {}

locals {
  account_id           = data.aws_caller_identity.current.account_id
  cloudtrail_bucket    = "${local.name_prefix}-cloudtrail-logs-${local.account_id}"
}

# =============================================================================
# GUARDDUTY
# =============================================================================

# -----------------------------------------------------------------------------
# GuardDuty Detector
#
# Enables continuous threat detection using ML, anomaly detection, and
# AWS threat intelligence feeds. Monitors:
#   - VPC Flow Logs (network threats)
#   - CloudTrail (API-level threats)
#   - DNS logs (C2 communication detection)
#   - S3 data events (data exfiltration)
#   - EKS/ECS (if applicable)
#   - Malware on EC2/EBS (via malware_protection)
# -----------------------------------------------------------------------------
resource "aws_guardduty_detector" "main" {
  enable = true

  # How quickly new findings appear in the console
  # FIFTEEN_MINUTES for dev (faster feedback during the lab)
  # SIX_HOURS for production (reduces noise)
  finding_publishing_frequency = "FIFTEEN_MINUTES"

  datasources {
    s3_logs {
      enable = true
    }
    kubernetes {
      audit_logs {
        enable = false
      }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true
        }
      }
    }
  }

  tags = {
    Name = "${local.name_prefix}-guardduty"
  }
}

# =============================================================================
# CLOUDTRAIL
# =============================================================================

# -----------------------------------------------------------------------------
# CloudTrail S3 Bucket — stores all API activity logs
#
# This bucket receives every CloudTrail log file. It is separate from the
# Terraform state bucket to keep audit logs isolated from infrastructure state.
# tfsec checks applied:
#   - Versioning enabled
#   - Server-side encryption enabled
#   - Public access blocked
#   - Access logging enabled
#   - Bucket policy restricts writes to CloudTrail service only
# -----------------------------------------------------------------------------
resource "aws_s3_bucket" "cloudtrail" {
  bucket        = local.cloudtrail_bucket
  force_destroy = true
}

resource "aws_s3_bucket_versioning" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Access logging for the CloudTrail bucket itself
resource "aws_s3_bucket_logging" "cloudtrail" {
  bucket        = aws_s3_bucket.cloudtrail.id
  target_bucket = aws_s3_bucket.cloudtrail.id
  target_prefix = "access-logs/"
}

# -----------------------------------------------------------------------------
# CloudTrail S3 Bucket Policy
#
# CloudTrail must be able to check the bucket ACL and write log files.
# This policy grants exactly those two permissions to the CloudTrail service
# and nothing else. It also denies insecure (non-HTTPS) transport.
# -----------------------------------------------------------------------------
resource "aws_s3_bucket_policy" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  depends_on = [aws_s3_bucket_public_access_block.cloudtrail]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.cloudtrail.arn
        Condition = {
          StringEquals = {
            "AWS:SourceArn" = "arn:aws:cloudtrail:${var.aws_region}:${local.account_id}:trail/${local.name_prefix}-trail"
          }
        }
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.cloudtrail.arn}/AWSLogs/${local.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "AWS:SourceArn" = "arn:aws:cloudtrail:${var.aws_region}:${local.account_id}:trail/${local.name_prefix}-trail"
          }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.cloudtrail.arn,
          "${aws_s3_bucket.cloudtrail.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# CloudWatch Log Group — CloudTrail event delivery (optional, for alerting)
# Sending CloudTrail to CloudWatch Logs enables metric filters and alarms
# e.g. alert when a security group is modified (AuthorizeSecurityGroupIngress)
# -----------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/aws/cloudtrail/${local.name_prefix}"
  retention_in_days = 90

  tags = {
    Name = "${local.name_prefix}-cloudtrail-logs"
  }
}

resource "aws_iam_role" "cloudtrail_cloudwatch" {
  name = "${local.name_prefix}-cloudtrail-cw-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Service = "cloudtrail.amazonaws.com"
      }
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "cloudtrail_cloudwatch" {
  name = "${local.name_prefix}-cloudtrail-cw-policy"
  role = aws_iam_role.cloudtrail_cloudwatch.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ]
      Resource = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
    }]
  })
}

# -----------------------------------------------------------------------------
# CloudTrail Trail
#
# Logs ALL management events (API calls that create/modify/delete resources)
# across ALL regions from a single trail.
#
# is_multi_region_trail = true   — catches API calls in any region
# enable_log_file_validation     — detects if log files are tampered with
# include_global_service_events  — captures IAM, STS, and other global events
#
# HOW TO USE FOR SECURITY INVESTIGATION:
#   aws cloudtrail lookup-events \
#     --lookup-attributes AttributeKey=EventName,AttributeValue=AuthorizeSecurityGroupIngress
#
#   This shows every security group change ever made — the exact audit trail
#   that would have caught the November 2023 misconfiguration immediately.
# -----------------------------------------------------------------------------
resource "aws_cloudtrail" "main" {
  name           = "${local.name_prefix}-trail"
  s3_bucket_name = aws_s3_bucket.cloudtrail.id

  # Catch API calls in every region, not just eu-west-1
  is_multi_region_trail = true

  # Include IAM and other global service events
  include_global_service_events = true

  # Detect log file tampering — integrity validation
  enable_log_file_validation = true

  # Also deliver to CloudWatch Logs for real-time alerting capability
  cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.cloudtrail_cloudwatch.arn

  depends_on = [aws_s3_bucket_policy.cloudtrail]

  tags = {
    Name = "${local.name_prefix}-cloudtrail"
  }
}

# -----------------------------------------------------------------------------
# CloudWatch Metric Filter + Alarm — Security Group Changes
#
# This alarm fires whenever ANY security group ingress rule is modified.
# In a production environment this would page the on-call security engineer.
# In this programme it demonstrates how to build automated detection on top
# of CloudTrail — the control that would have caught November 2023 in real time.
# -----------------------------------------------------------------------------
resource "aws_cloudwatch_log_metric_filter" "security_group_changes" {
  name           = "${local.name_prefix}-sg-changes"
  pattern        = "{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || ($.eventName = RevokeSecurityGroupEgress) }"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name

  metric_transformation {
    name      = "SecurityGroupChanges"
    namespace = "VaultBridge/SecurityEvents"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "security_group_changes" {
  alarm_name          = "${local.name_prefix}-security-group-change-detected"
  alarm_description   = "Fires when any security group rule is modified. Investigate immediately."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "SecurityGroupChanges"
  namespace           = "VaultBridge/SecurityEvents"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  tags = {
    Name = "${local.name_prefix}-sg-change-alarm"
  }
}
