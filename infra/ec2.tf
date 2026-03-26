# =============================================================================
# EC2 — Application Server
#
# Resources:
#   - aws_key_pair         : SSH key pair from your local public key
#   - aws_instance         : Amazon Linux 2023, t3.micro, public subnet
#   - aws_eip              : Elastic IP (stable public IP address)
#
# Security hardening applied:
#   - IMDSv2 enforced (http_tokens = "required")
#     Prevents SSRF attacks from stealing IAM credentials via the metadata
#     service. tfsec flags the absence of this as HIGH.
#   - Root volume encrypted with AES-256 (encrypted = true)
#     tfsec flags unencrypted root volumes as HIGH.
#   - No direct public IP — Elastic IP is used instead
#   - SSH access restricted to var.my_ip_cidr only (enforced in security_groups.tf)
#   - user_data installs postgresql15 client and runs system updates on boot
# =============================================================================

# -----------------------------------------------------------------------------
# Data Source — Latest Amazon Linux 2023 AMI
# Always resolves to the current latest AMI in the configured region.
# Pinned to x86_64 to match t3.micro instance type.
# -----------------------------------------------------------------------------
data "aws_ami" "amazon_linux_2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-*-x86_64"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# -----------------------------------------------------------------------------
# Key Pair — imports your local SSH public key into AWS
# -----------------------------------------------------------------------------
resource "aws_key_pair" "main" {
  key_name   = var.ec2_key_name
  public_key = file(var.ec2_public_key_path)

  tags = {
    Name = "${local.name_prefix}-keypair"
  }
}

# -----------------------------------------------------------------------------
# EC2 Instance — Application Server
# -----------------------------------------------------------------------------
resource "aws_instance" "app" {
  ami                    = data.aws_ami.amazon_linux_2023.id
  instance_type          = var.ec2_instance_type
  subnet_id              = aws_subnet.public[0].id
  vpc_security_group_ids = [aws_security_group.ec2.id]
  key_name               = aws_key_pair.main.key_name

  # Do NOT assign a public IP directly — we use an Elastic IP below
  associate_public_ip_address = false

  # ---- IMDSv2 Enforcement --------------------------------------------------
  # Requires a session-oriented token to access the instance metadata service.
  # Prevents SSRF attacks from reading IAM credentials via:
  #   http://169.254.169.254/latest/meta-data/iam/security-credentials/
  # tfsec HIGH finding if http_tokens = "optional" (the insecure default).
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "enabled"
  }

  # ---- Encrypted Root Volume -----------------------------------------------
  # Encrypts data at rest on the OS disk.
  # tfsec HIGH finding if encrypted = false.
  root_block_device {
    volume_type           = "gp3"
    volume_size           = 20
    encrypted             = true
    delete_on_termination = true

    tags = {
      Name = "${local.name_prefix}-app-root-volume"
    }
  }

  # ---- User Data -----------------------------------------------------------
  # Runs on first boot. Installs the PostgreSQL 15 client so the EC2 instance
  # can connect to RDS for verification tasks.
  user_data = base64encode(<<-EOF
    #!/bin/bash
    set -e

    # System updates
    dnf update -y

    # PostgreSQL 15 client for connecting to RDS
    dnf install -y postgresql15

    # Signal that user_data completed successfully
    echo "VaultBridge app server initialised" > /var/log/vaultbridge-init.log
    echo "Timestamp: $(date)" >> /var/log/vaultbridge-init.log
  EOF
  )

  # Replace instance if user_data changes (required for changes to take effect)
  user_data_replace_on_change = false

  tags = {
    Name = "${local.name_prefix}-app-server"
  }
}

# -----------------------------------------------------------------------------
# Elastic IP — stable public IP address for the EC2 instance
# Using an EIP rather than a direct public IP means the IP is preserved if
# the instance is stopped and restarted.
# -----------------------------------------------------------------------------
resource "aws_eip" "app" {
  instance = aws_instance.app.id
  domain   = "vpc"

  # EIP depends on the IGW being attached to the VPC
  depends_on = [aws_internet_gateway.main]

  tags = {
    Name = "${local.name_prefix}-app-eip"
  }
}
