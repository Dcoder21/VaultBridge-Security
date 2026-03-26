# VaultBridge Financial Technologies
## Infrastructure Modernisation Programme — Terraform Solution

> Security-Oriented Edition: IaC + tfsec + GuardDuty + CloudTrail

---

## Architecture Overview

```
Internet
    |
    | (port 80/443 open, port 22 restricted to your IP)
    |
[Internet Gateway]
    |
[Public Subnet A]  [Public Subnet B]
   EC2 (app)
    |
    | (port 5432, EC2 security group ID only)
    |
[Private Subnet A] [Private Subnet B]
   RDS (postgres)     (standby)

Security Controls:
  - tfsec      : pre-deployment static security scanning
  - GuardDuty  : continuous threat detection (runtime)
  - CloudTrail : full API audit trail (who changed what, when)
  - Flow Logs  : network traffic metadata
```

---

## Prerequisites

```bash
# Check all tools are installed
terraform --version   # >= 1.5.0
tfsec --version
aws --version         # v2
git --version

# Verify AWS credentials
aws sts get-caller-identity
```

---

## Step 1 — Bootstrap (run once)

Creates the S3 bucket and DynamoDB table for remote state.

```bash
cd bootstrap/

terraform init
terraform fmt -recursive
tfsec .
terraform plan
terraform apply

# Note the outputs — you need them for Step 2
terraform output
```

---

## Step 2 — Configure the infra/ backend

Edit `infra/backend.tf` and replace the placeholder values with the outputs
from Step 1:

```hcl
bucket         = "vaultbridge-tfstate-XXXX"   # from state_bucket_name output
dynamodb_table = "vaultbridge-tfstate-lock"    # from dynamodb_table_name output
```

Also update `infra/iam.tf` locals with the bucket and table ARNs.

---

## Step 3 — Configure your variables

```bash
cd infra/
cp terraform.tfvars.example terraform.tfvars

# Edit terraform.tfvars with your actual values
# Find your public IP:
curl ifconfig.me
```

---

## Step 4 — The Deployment Workflow (follow every time)

```bash
cd infra/

# 1. Format
terraform fmt -recursive

# 2. Validate syntax
terraform validate

# 3. SECURITY SCAN — resolve or document all HIGH/CRITICAL findings
tfsec .

# 4. Preview changes
terraform plan -out=tfplan

# 5. Peer review the plan output
# (get a teammate to review before applying)

# 6. Apply
terraform apply tfplan

# 7. Verify
terraform output

# 8. Commit
git add .
git commit -m "feat: describe what changed and why"
```

---

## Verification Commands (post-apply)

### SSH into EC2
```bash
ssh -i ~/.ssh/id_rsa ec2-user@$(terraform output -raw ec2_public_ip)
```

### Connect to RDS from inside EC2
```bash
psql -h $(terraform output -raw rds_endpoint | cut -d: -f1) \
     -U vaultbridge_admin \
     -d appdb
```

### Verify IMDSv2 is enforced (from inside EC2)
```bash
# This should fail — no token provided
curl http://169.254.169.254/latest/meta-data/

# This should work — token provided
TOKEN=$(curl -X PUT "http://169.254.169.254/latest/api/token" \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
curl -H "X-aws-ec2-metadata-token: $TOKEN" \
  http://169.254.169.254/latest/meta-data/
```

### Check GuardDuty is active
```bash
aws guardduty list-detectors --region eu-west-1
```

### Generate sample GuardDuty finding (lab exercise)
```bash
aws guardduty create-sample-findings \
  --region eu-west-1 \
  --detector-id $(terraform output -raw guardduty_detector_id) \
  --finding-types 'UnauthorizedAccess:EC2/SSHBruteForce'
```

### Query CloudTrail for security group changes
```bash
aws cloudtrail lookup-events \
  --region eu-west-1 \
  --lookup-attributes AttributeKey=EventName,AttributeValue=AuthorizeSecurityGroupIngress
```

### View VPC Flow Logs
```bash
aws logs describe-log-groups \
  --log-group-name-prefix /aws/vpc/flowlogs/

aws logs filter-log-events \
  --log-group-name /aws/vpc/flowlogs/vaultbridge-dev \
  --filter-pattern "REJECT"
```

---

## Teardown

```bash
cd infra/
terraform destroy

# Confirm EC2, RDS, and VPC are removed:
aws ec2 describe-instances --region eu-west-1
aws rds describe-db-instances --region eu-west-1

# State file should be empty:
terraform state list
```

---

## Security Audit Checklist (sign off before teardown)

- [ ] No `0.0.0.0/0` on any sensitive port (SSH, PostgreSQL)
- [ ] RDS `publicly_accessible = false`
- [ ] RDS `storage_encrypted = true`
- [ ] EC2 root volume `encrypted = true`
- [ ] EC2 IMDSv2 `http_tokens = "required"`
- [ ] GuardDuty detector enabled and active
- [ ] CloudTrail trail logging to S3
- [ ] VPC Flow Logs active (all traffic)
- [ ] S3 state bucket: versioning on, public access blocked, encryption on
- [ ] tfsec zero HIGH or CRITICAL findings on final codebase
- [ ] terraform.tfvars not committed to git

---

## File Reference

| File | Purpose |
|------|---------|
| `bootstrap/main.tf` | S3 bucket + DynamoDB for remote state (run once) |
| `infra/backend.tf` | Points Terraform to the remote S3 state |
| `infra/providers.tf` | AWS provider config and version constraints |
| `infra/variables.tf` | All input variable declarations |
| `infra/vpc.tf` | VPC, subnets, IGW, route tables, VPC Flow Logs |
| `infra/security_groups.tf` | EC2 and RDS firewall rules (tfsec-clean) |
| `infra/iam.tf` | Least-privilege policy for the Terraform user |
| `infra/security.tf` | GuardDuty, CloudTrail, CW alarm for SG changes |
| `infra/ec2.tf` | Application server with IMDSv2 and encrypted volume |
| `infra/rds.tf` | PostgreSQL in private subnet, encrypted, no public access |
| `infra/outputs.tf` | Post-apply reference values and ready-to-use commands |
