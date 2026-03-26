# =============================================================================
# Security Groups
#
# TWO security groups:
#   1. EC2 Security Group  — controls traffic to/from the application server
#   2. RDS Security Group  — controls traffic to/from the database
#
# CRITICAL SECURITY RULES:
#   - SSH (port 22) is restricted to var.my_ip_cidr ONLY — never 0.0.0.0/0
#   - PostgreSQL (port 5432) is restricted to the EC2 security group ID ONLY
#     It does NOT use a CIDR range. This means ONLY the EC2 instance can
#     reach the database — not any other resource in the VPC.
#   - The November 2023 incident was caused by changing the RDS rule to
#     0.0.0.0/0. tfsec would have flagged that as CRITICAL before apply.
#
# tfsec findings addressed:
#   - No 0.0.0.0/0 on SSH or database ports
#   - Description fields populated on all rules (tfsec requires this)
#   - Egress restricted to known destinations where possible
# =============================================================================

# -----------------------------------------------------------------------------
# EC2 Security Group — Application Server
# -----------------------------------------------------------------------------
resource "aws_security_group" "ec2" {
  name        = "${local.name_prefix}-ec2-sg"
  description = "Security group for the VaultBridge application server"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-ec2-sg"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# SSH — restricted to your IP only
# tfsec: cidr_ipv4 must not be 0.0.0.0/0 on port 22
resource "aws_vpc_security_group_ingress_rule" "ec2_ssh" {
  security_group_id = aws_security_group.ec2.id
  description       = "SSH access from operator IP only"

  ip_protocol = "tcp"
  from_port   = 22
  to_port     = 22
  cidr_ipv4   = var.my_ip_cidr
}

# HTTP — open to internet for the application layer
resource "aws_vpc_security_group_ingress_rule" "ec2_http" {
  security_group_id = aws_security_group.ec2.id
  description       = "HTTP traffic from the internet"

  ip_protocol = "tcp"
  from_port   = 80
  to_port     = 80
  cidr_ipv4   = "0.0.0.0/0"
}

# HTTPS — open to internet for the application layer
resource "aws_vpc_security_group_ingress_rule" "ec2_https" {
  security_group_id = aws_security_group.ec2.id
  description       = "HTTPS traffic from the internet"

  ip_protocol = "tcp"
  from_port   = 443
  to_port     = 443
  cidr_ipv4   = "0.0.0.0/0"
}

# Egress — allow HTTPS out (for yum updates, AWS API calls)
resource "aws_vpc_security_group_egress_rule" "ec2_https_out" {
  security_group_id = aws_security_group.ec2.id
  description       = "HTTPS egress for package updates and AWS API calls"

  ip_protocol = "tcp"
  from_port   = 443
  to_port     = 443
  cidr_ipv4   = "0.0.0.0/0"
}

# Egress — allow PostgreSQL out to the RDS security group only
resource "aws_vpc_security_group_egress_rule" "ec2_postgres_out" {
  security_group_id            = aws_security_group.ec2.id
  description                  = "PostgreSQL egress to RDS security group only"

  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.rds.id
}

# Egress — allow HTTP out for yum metadata (Amazon Linux 2023 repos use HTTP)
resource "aws_vpc_security_group_egress_rule" "ec2_http_out" {
  security_group_id = aws_security_group.ec2.id
  description       = "HTTP egress for package repository metadata"

  ip_protocol = "tcp"
  from_port   = 80
  to_port     = 80
  cidr_ipv4   = "0.0.0.0/0"
}

# -----------------------------------------------------------------------------
# RDS Security Group — Database
#
# SINGLE INGRESS RULE: port 5432 from the EC2 security group ID.
# NO CIDR ranges. No 0.0.0.0/0. No /16 or /24 ranges.
# Only the EC2 instance in the ec2 security group can reach this database.
#
# This is the rule that was misconfigured in November 2023.
# tfsec would flag any cidr_ipv4 on port 5432 as CRITICAL.
# -----------------------------------------------------------------------------
resource "aws_security_group" "rds" {
  name        = "${local.name_prefix}-rds-sg"
  description = "Security group for the VaultBridge RDS PostgreSQL database"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-rds-sg"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# PostgreSQL ingress — EC2 security group ONLY, never a CIDR range
resource "aws_vpc_security_group_ingress_rule" "rds_postgres" {
  security_group_id            = aws_security_group.rds.id
  description                  = "PostgreSQL access from EC2 application server only"

  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.ec2.id
}

# RDS has no egress rules — managed RDS does not need outbound internet access
# Absence of egress rules = implicit deny all outbound
