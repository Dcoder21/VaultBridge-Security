# =============================================================================
# RDS — PostgreSQL Database
#
# Resources:
#   - aws_db_subnet_group   : spans both private subnets (required for RDS)
#   - aws_db_parameter_group: postgres15 with connection logging enabled
#   - aws_db_instance       : PostgreSQL 15, db.t3.micro, private subnet
#
# Security hardening applied:
#   - publicly_accessible = false
#     RDS is not reachable from the internet. This + private subnet = two
#     independent layers of isolation. tfsec flags publicly_accessible = true
#     as CRITICAL.
#   - storage_encrypted = true
#     Encrypts data at rest. tfsec flags unencrypted RDS as HIGH.
#   - No hardcoded credentials — sourced from variables (sensitive = true)
#     tfsec flags hardcoded passwords as CRITICAL.
#   - log_connections enabled in parameter group
#     Logs every database connection attempt — essential for security audit.
#   - Multi-AZ not enabled for cost reasons in dev. Enable for staging/prod.
#
# The November 2023 incident: publicly_accessible was false, but the security
# group was misconfigured to 0.0.0.0/0. The database was in a public subnet.
# This implementation places the database in a PRIVATE SUBNET with no IGW
# route AND publicly_accessible = false — two independent controls.
# =============================================================================

# -----------------------------------------------------------------------------
# DB Subnet Group — spans both private subnets across 2 AZs
# RDS requires a subnet group with at least 2 subnets in different AZs.
# Both subnets here are private — no internet gateway route.
# -----------------------------------------------------------------------------
resource "aws_db_subnet_group" "main" {
  name        = "${local.name_prefix}-db-subnet-group"
  description = "Subnet group for VaultBridge RDS instance — private subnets only"
  subnet_ids  = aws_subnet.private[*].id

  tags = {
    Name = "${local.name_prefix}-db-subnet-group"
  }
}

# -----------------------------------------------------------------------------
# DB Parameter Group — PostgreSQL 15 with security-relevant settings
# -----------------------------------------------------------------------------
resource "aws_db_parameter_group" "postgres15" {
  name        = "${local.name_prefix}-postgres15-params"
  family      = "postgres15"
  description = "VaultBridge PostgreSQL 15 parameter group with connection logging"

  # Log all connection attempts — visible in CloudWatch Logs
  # Essential for detecting brute-force attacks against the database
  parameter {
    name  = "log_connections"
    value = "1"
  }

  # Log all disconnections
  parameter {
    name  = "log_disconnections"
    value = "1"
  }

  # Log queries that take longer than 1 second (performance + security)
  parameter {
    name  = "log_min_duration_statement"
    value = "1000"
  }

  tags = {
    Name = "${local.name_prefix}-postgres15-params"
  }
}

# -----------------------------------------------------------------------------
# RDS Instance — PostgreSQL 15
# -----------------------------------------------------------------------------
resource "aws_db_instance" "main" {
  identifier = "${local.name_prefix}-postgres"

  # Engine
  engine         = "postgres"
  engine_version = "15.4"
  instance_class = var.db_instance_class

  # Storage — gp3 is cheaper and faster than gp2
  allocated_storage     = var.db_allocated_storage
  max_allocated_storage = 100
  storage_type          = "gp3"

  # ---- Encryption ----------------------------------------------------------
  # tfsec HIGH finding if storage_encrypted = false
  storage_encrypted = true

  # ---- Credentials ---------------------------------------------------------
  # Sourced from variables marked sensitive = true
  # NEVER hardcode these values here or in terraform.tfvars committed to git
  db_name  = var.db_name
  username = var.db_username
  password = var.db_password

  # ---- Network -------------------------------------------------------------
  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.rds.id]

  # tfsec CRITICAL finding if publicly_accessible = true
  # Combined with private subnet placement = two independent isolation layers
  publicly_accessible = false

  # ---- Parameter Group -----------------------------------------------------
  parameter_group_name = aws_db_parameter_group.postgres15.name

  # ---- Backup and Recovery -------------------------------------------------
  backup_retention_period = 7
  backup_window           = "03:00-04:00"
  maintenance_window      = "Mon:04:00-Mon:05:00"

  # Set to false for dev to allow terraform destroy without a final snapshot.
  # MUST be true in staging and production environments.
  skip_final_snapshot = true
  deletion_protection = false

  # ---- Monitoring ----------------------------------------------------------
  # Enable enhanced monitoring (requires an IAM role — simplified here for dev)
  monitoring_interval = 0

  # ---- Performance Insights ------------------------------------------------
  performance_insights_enabled = false

  # Enable auto minor version upgrades for security patches
  auto_minor_version_upgrade = true

  # ---- Multi-AZ ------------------------------------------------------------
  # Set to true for staging and production environments
  # Disabled here to minimise cost for the intern lab environment
  multi_az = false

  tags = {
    Name = "${local.name_prefix}-postgres"
  }
}
