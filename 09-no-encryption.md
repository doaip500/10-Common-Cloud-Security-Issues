# ☁️ Cloud Security Problem #9 — No Encryption (Data at Rest & In Transit)

> **Severity:** 🟠 High  
> **Category:** Cryptography  
> **MITRE ATT&CK:** [T1040 – Network Sniffing](https://attack.mitre.org/techniques/T1040/)  
> **CWE:** [CWE-311 – Missing Encryption of Sensitive Data](https://cwe.mitre.org/data/definitions/311.html)

---

## Table of Contents

- [Overview](#overview)
- [Why It Happens](#why-it-happens)
- [What Can Go Wrong](#what-can-go-wrong)
- [How to Detect It](#how-to-detect-it)
- [The Fix](#the-fix)
  - [Option 1: Encrypt AWS Storage at Rest](#option-1-encrypt-aws-storage-at-rest)
  - [Option 2: Enforce TLS In Transit](#option-2-enforce-tls-in-transit)
  - [Option 3: Encrypt Azure & GCP Storage](#option-3-encrypt-azure--gcp-storage)
  - [Option 4: Database Encryption](#option-4-database-encryption)
  - [Option 5: Application-Layer Encryption (Field Encryption)](#option-5-application-layer-encryption-field-encryption)
- [Verification](#verification)
- [Hardening Checklist](#hardening-checklist)
- [Real-World CVEs & Incidents](#real-world-cves--incidents)
- [References](#references)

---

## Overview

Unencrypted data at rest and in transit exposes sensitive information to anyone who gains access to the underlying storage, network traffic, or backup files. In cloud environments, data travels across shared infrastructure, and storage volumes, database snapshots, and S3 objects can be copied or accessed through misconfigurations. Encryption ensures that even if access controls fail, data remains unreadable.

Compliance frameworks (GDPR, HIPAA, PCI-DSS, SOC 2) mandate encryption — its absence also creates regulatory liability beyond the security risk.

---

## Why It Happens

- Encryption not enabled because it adds latency (often negligible)
- Legacy databases migrated to cloud without encryption review
- HTTP used internally because "it's behind a firewall"
- EBS volumes created without encryption — AWS default was unencrypted until recently
- Self-signed or expired certificates left in place
- No TLS policy enforced on load balancers — TLS 1.0/1.1 still accepted
- Database backups and snapshots not subject to same controls as live DB

```bash
# Common state — S3 bucket with no default encryption
aws s3api get-bucket-encryption --bucket my-data-bucket
# An error occurred (ServerSideEncryptionConfigurationNotFoundError)

# EBS volume with no encryption
aws ec2 describe-volumes --query "Volumes[?Encrypted==\`false\`].VolumeId"
# ["vol-0abc123", "vol-0def456", ...]
```

---

## What Can Go Wrong

| Scenario | Impact |
|---|---|
| Unencrypted EBS snapshot shared accidentally | Full disk contents readable by anyone with access |
| HTTP between services on internal network | Credentials and data intercepted via SSRF or compromised host |
| Unencrypted DB backup in S3 | Backup exfiltrated → full data breach without touching live DB |
| TLS 1.0/1.1 accepted | POODLE/BEAST attacks decrypt traffic |
| Expired TLS certificate | Service disruption AND potential MITM |
| Database without encryption at rest | Physical disk theft or cloud provider access = plaintext data |

---

## How to Detect It

### AWS — Find unencrypted resources

```bash
# Find unencrypted EBS volumes
aws ec2 describe-volumes \
  --query "Volumes[?Encrypted==\`false\`].{ID:VolumeId,Size:Size,State:State}" \
  --output table

# Find unencrypted RDS instances
aws rds describe-db-instances \
  --query "DBInstances[?StorageEncrypted==\`false\`].{ID:DBInstanceIdentifier,Engine:Engine}"

# Find S3 buckets without default encryption
for bucket in $(aws s3api list-buckets --query "Buckets[].Name" --output text); do
  result=$(aws s3api get-bucket-encryption --bucket $bucket 2>&1)
  if echo "$result" | grep -q "ServerSideEncryptionConfigurationNotFoundError"; then
    echo "NO ENCRYPTION: $bucket"
  fi
done

# Find Load Balancers accepting old TLS versions
aws elbv2 describe-ssl-policies \
  --query "SslPolicies[?contains(SslProtocols, 'TLSv1') || contains(SslProtocols, 'TLSv1.1')]"
```

### Check TLS configuration

```bash
# Test TLS version support
nmap --script ssl-enum-ciphers -p 443 example.com

# Check with testssl.sh
docker run --rm drwetter/testssl.sh https://api.example.com

# Check certificate expiry
echo | openssl s_client -connect api.example.com:443 2>/dev/null | \
  openssl x509 -noout -dates

# Check for HTTP endpoints (unencrypted)
curl -v http://api.example.com 2>&1 | grep "Connected to"
```

### Use Prowler

```bash
prowler aws --check s3_bucket_default_encryption \
               ec2_ebs_volume_encryption \
               rds_instance_storage_encrypted \
               elb_ssl_listeners \
               acm_certificates_expiration_check
```

---

## The Fix

### Option 1: Encrypt AWS Storage at Rest

```bash
# Enable S3 default encryption (AES-256 or KMS)
aws s3api put-bucket-encryption \
  --bucket my-data-bucket \
  --server-side-encryption-configuration '{
    "Rules": [{
      "ApplyServerSideEncryptionByDefault": {
        "SSEAlgorithm": "aws:kms",
        "KMSMasterKeyID": "arn:aws:kms:us-east-1:123456789012:key/my-key-id"
      },
      "BucketKeyEnabled": true
    }]
  }'

# Enable account-level EBS encryption by default
aws ec2 enable-ebs-encryption-by-default --region us-east-1

# Confirm
aws ec2 get-ebs-encryption-by-default
# { "EbsEncryptionByDefault": true }
```

**Encrypt an existing unencrypted EBS volume:**

```bash
# Create encrypted snapshot from unencrypted volume
aws ec2 create-snapshot \
  --volume-id vol-0abc123 \
  --description "pre-encryption snapshot"

# Copy snapshot with encryption
aws ec2 copy-snapshot \
  --source-region us-east-1 \
  --source-snapshot-id snap-0abc123 \
  --encrypted \
  --kms-key-id alias/aws/ebs \
  --description "encrypted copy"

# Create new encrypted volume from snapshot, attach to instance
```

**Terraform — enforce encryption:**

```hcl
# S3 — KMS encrypted
resource "aws_s3_bucket_server_side_encryption_configuration" "main" {
  bucket = aws_s3_bucket.main.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.s3.arn
    }
    bucket_key_enabled = true
  }
}

# RDS — encrypted at rest
resource "aws_db_instance" "main" {
  identifier        = "prod-db"
  engine            = "postgres"
  instance_class    = "db.t3.medium"
  storage_encrypted = true  # ← required
  kms_key_id        = aws_kms_key.rds.arn
}

# EBS — encrypted root volume
resource "aws_instance" "app" {
  ami           = data.aws_ami.amazon_linux.id
  instance_type = "t3.medium"

  root_block_device {
    encrypted   = true
    kms_key_id  = aws_kms_key.ebs.arn
  }
}
```

### Option 2: Enforce TLS In Transit

```hcl
# AWS ALB — enforce TLS 1.2+ only
resource "aws_alb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"  # TLS 1.2 + 1.3 only
  certificate_arn   = aws_acm_certificate.main.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

# Redirect HTTP to HTTPS
resource "aws_alb_listener" "http_redirect" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}
```

**S3 — deny unencrypted transport:**

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyNonSSL",
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": [
      "arn:aws:s3:::my-bucket",
      "arn:aws:s3:::my-bucket/*"
    ],
    "Condition": {
      "Bool": {
        "aws:SecureTransport": "false"
      }
    }
  }]
}
```

**ACM certificate auto-renewal:**

```bash
# Request a certificate (auto-renews if DNS validated)
aws acm request-certificate \
  --domain-name api.example.com \
  --validation-method DNS \
  --subject-alternative-names "*.example.com"

# Set up CloudWatch alarm for certificate expiry
aws cloudwatch put-metric-alarm \
  --alarm-name cert-expiry-warning \
  --metric-name DaysToExpiry \
  --namespace AWS/CertificateManager \
  --statistic Minimum \
  --period 86400 \
  --evaluation-periods 1 \
  --threshold 30 \
  --comparison-operator LessThanThreshold \
  --alarm-actions <sns-topic-arn>
```

### Option 3: Encrypt Azure & GCP Storage

```bash
# Azure — enable Customer Managed Key for storage account
az storage account update \
  --name mystorageaccount \
  --resource-group myrg \
  --encryption-key-source Microsoft.Keyvault \
  --encryption-key-vault https://mykeyvault.vault.azure.net/ \
  --encryption-key-name mykey \
  --encryption-key-version <key-version>

# Azure — enforce HTTPS only
az storage account update \
  --name mystorageaccount \
  --resource-group myrg \
  --https-only true \
  --min-tls-version TLS1_2
```

```bash
# GCP — use CMEK for Cloud Storage
gsutil kms authorize -p <project-id> -k projects/<project>/locations/global/keyRings/my-ring/cryptoKeys/my-key

gsutil defstorageclass set -b gs://my-bucket
gsutil kms encryption \
  -k projects/<project>/locations/global/keyRings/my-ring/cryptoKeys/my-key \
  gs://my-bucket
```

### Option 4: Database Encryption

```bash
# Enable RDS encryption on existing unencrypted instance
# (Must snapshot → copy encrypted → restore — can't encrypt in place)

# Step 1: Take snapshot
aws rds create-db-snapshot \
  --db-instance-identifier mydb \
  --db-snapshot-identifier mydb-pre-encryption

# Step 2: Copy snapshot with encryption
aws rds copy-db-snapshot \
  --source-db-snapshot-identifier mydb-pre-encryption \
  --target-db-snapshot-identifier mydb-encrypted \
  --kms-key-id alias/aws/rds

# Step 3: Restore encrypted instance from snapshot
aws rds restore-db-instance-from-db-snapshot \
  --db-instance-identifier mydb-encrypted \
  --db-snapshot-identifier mydb-encrypted
```

### Option 5: Application-Layer Encryption (Field Encryption)

```python
from cryptography.fernet import Fernet
import boto3
import base64

# Fetch encryption key from KMS (never store key in code)
def get_encryption_key() -> bytes:
    kms = boto3.client("kms")
    response = kms.generate_data_key(
        KeyId="alias/myapp-data-key",
        KeySpec="AES_256"
    )
    return response["Plaintext"]  # Use in memory, never store

# Encrypt sensitive fields before storing in DB
def encrypt_field(plaintext: str, key: bytes) -> str:
    f = Fernet(base64.urlsafe_b64encode(key[:32]))
    return f.encrypt(plaintext.encode()).decode()

def decrypt_field(ciphertext: str, key: bytes) -> str:
    f = Fernet(base64.urlsafe_b64encode(key[:32]))
    return f.decrypt(ciphertext.encode()).decode()

# Usage
key = get_encryption_key()
encrypted_ssn = encrypt_field("123-45-6789", key)
# Store encrypted_ssn in database — even DB admin can't read it
```

---

## Verification

```bash
# 1. Confirm EBS encryption by default
aws ec2 get-ebs-encryption-by-default
# Expected: { "EbsEncryptionByDefault": true }

# 2. Confirm no unencrypted volumes
aws ec2 describe-volumes --query "Volumes[?Encrypted==\`false\`]" --output text
# Expected: empty

# 3. Test TLS version — reject TLS 1.1
curl --tlsv1.1 --tls-max 1.1 https://api.example.com
# Expected: SSL error (connection refused)

# 4. Test HTTP redirect to HTTPS
curl -I http://api.example.com
# Expected: 301 → https://

# 5. Run Checkov for encryption checks
checkov -d . --check CKV_AWS_19,CKV_AWS_75,CKV_AWS_17

# 6. Check certificate expiry
echo | openssl s_client -connect api.example.com:443 2>/dev/null | \
  openssl x509 -noout -enddate
```

---

## Hardening Checklist

- [ ] EBS encryption by default enabled in all AWS accounts and regions
- [ ] All S3 buckets have default encryption (SSE-KMS preferred over SSE-S3)
- [ ] All RDS/Aurora instances have `storage_encrypted = true`
- [ ] All DynamoDB tables have encryption enabled
- [ ] S3 bucket policy denies access over HTTP (`aws:SecureTransport: false`)
- [ ] ALB/API Gateway configured with TLS 1.2+ policy only
- [ ] HTTP redirects to HTTPS on all public endpoints
- [ ] ACM certificates used (auto-renewal) — no manually managed certs
- [ ] CloudWatch alarm on certificate expiry < 30 days
- [ ] Azure storage accounts: `https-only = true`, `min-tls-version = TLS1_2`
- [ ] GCP: Uniform bucket access + CMEK on sensitive buckets
- [ ] Kubernetes secrets encrypted at rest (etcd encryption configured)
- [ ] Database backups and snapshots inherit encryption settings

---

## Real-World CVEs & Incidents

| Incident | Year | Summary |
|---|---|---|
| Marriott/Starwood breach | 2018 | 500M guest records — data stored unencrypted, breach undetected for 4 years |
| Sina Weibo | 2020 | 538M records exfiltrated — passwords stored with weak/no hashing |
| Facebook (Meta) | 2019 | Hundreds of millions of passwords stored in plaintext internal logs |
| GoDaddy breach | 2021 | 1.2M WordPress customers — SSL private keys exposed unencrypted |
| LastPass breach | 2022 | Encrypted vaults stolen — weak master passwords allow offline cracking of unencrypted vault metadata |

---

## References

- [AWS EBS Encryption](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html)
- [AWS S3 Server-Side Encryption](https://docs.aws.amazon.com/AmazonS3/latest/userguide/serv-side-encryption.html)
- [AWS KMS best practices](https://docs.aws.amazon.com/kms/latest/developerguide/best-practices.html)
- [Azure Storage Encryption](https://learn.microsoft.com/en-us/azure/storage/common/storage-service-encryption)
- [GCP Encryption at rest](https://cloud.google.com/docs/security/encryption/default-encryption)
- [Mozilla TLS Observatory](https://observatory.mozilla.org/)
- [testssl.sh](https://testssl.sh/)
- [MITRE T1040 — Network Sniffing](https://attack.mitre.org/techniques/T1040/)

---

*Part of the [cloud-security-problems](../) series — practical write-ups on real-world security issues companies face in cloud environments.*
