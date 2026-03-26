# =============================================================================
# Outputs
#
# These values are printed after terraform apply and stored in the state file.
# Use them to:
#   - SSH into the EC2 instance
#   - Connect to RDS from inside EC2
#   - Verify GuardDuty and CloudTrail are active
#   - Reference in documentation and security checklists
# =============================================================================

# -----------------------------------------------------------------------------
# VPC
# -----------------------------------------------------------------------------
output "vpc_id" {
  description = "VPC ID"
  value       = aws_vpc.main.id
}

output "public_subnet_ids" {
  description = "IDs of the public subnets (EC2 tier)"
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "IDs of the private subnets (RDS tier)"
  value       = aws_subnet.private[*].id
}

# -----------------------------------------------------------------------------
# EC2
# -----------------------------------------------------------------------------
output "ec2_public_ip" {
  description = "Elastic IP address of the application server. SSH: ssh -i ~/.ssh/id_rsa ec2-user@<this value>"
  value       = aws_eip.app.public_ip
}

output "ec2_instance_id" {
  description = "EC2 instance ID"
  value       = aws_instance.app.id
}

output "ec2_ssh_command" {
  description = "Ready-to-use SSH command"
  value       = "ssh -i ~/.ssh/id_rsa ec2-user@${aws_eip.app.public_ip}"
}

# -----------------------------------------------------------------------------
# RDS
# -----------------------------------------------------------------------------
output "rds_endpoint" {
  description = "RDS instance endpoint. Connect from EC2: psql -h <endpoint> -U <username> -d appdb"
  value       = aws_db_instance.main.endpoint
}

output "rds_port" {
  description = "RDS instance port"
  value       = aws_db_instance.main.port
}

output "rds_database_name" {
  description = "Initial database name"
  value       = aws_db_instance.main.db_name
}

output "rds_psql_command" {
  description = "psql connection command (run from inside EC2)"
  value       = "psql -h ${aws_db_instance.main.address} -U ${var.db_username} -d ${var.db_name}"
  sensitive   = true
}

# -----------------------------------------------------------------------------
# Security
# -----------------------------------------------------------------------------
output "guardduty_detector_id" {
  description = "GuardDuty detector ID. Use for: aws guardduty create-sample-findings --detector-id <this value>"
  value       = aws_guardduty_detector.main.id
}

output "cloudtrail_trail_arn" {
  description = "CloudTrail trail ARN"
  value       = aws_cloudtrail.main.arn
}

output "cloudtrail_s3_bucket" {
  description = "S3 bucket receiving CloudTrail logs"
  value       = aws_s3_bucket.cloudtrail.id
}

output "cloudtrail_lookup_command" {
  description = "CloudTrail query to find all security group changes — the audit command for November 2023 scenario"
  value       = "aws cloudtrail lookup-events --region ${var.aws_region} --lookup-attributes AttributeKey=EventName,AttributeValue=AuthorizeSecurityGroupIngress"
}

output "guardduty_sample_findings_command" {
  description = "Command to generate sample GuardDuty findings for lab exercise"
  value       = "aws guardduty create-sample-findings --region ${var.aws_region} --detector-id ${aws_guardduty_detector.main.id} --finding-types 'UnauthorizedAccess:EC2/SSHBruteForce'"
}

# -----------------------------------------------------------------------------
# Flow Logs
# -----------------------------------------------------------------------------
output "vpc_flow_log_group" {
  description = "CloudWatch Log Group receiving VPC Flow Logs"
  value       = aws_cloudwatch_log_group.vpc_flow_logs.name
}
