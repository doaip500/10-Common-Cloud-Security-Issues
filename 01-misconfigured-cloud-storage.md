# ☁️ Cloud Security Problem #1 — Misconfigured Cloud Storage (S3, Blob, Buckets)

> **Severity:** 🔴 Critical  
> **Category:** Configuration  
> **MITRE ATT&CK:** [T1530 – Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/)  
> **CWE:** [CWE-732 – Incorrect Permission Assignment for Critical Resource](https://cwe.mitre.org/data/definitions/732.html)

---

## Table of Contents

- [Overview](#overview)
- [Why It Happens](#why-it-happens)
- [What Can Go Wrong](#what-can-go-wrong)
- [How to Detect It](#how-to-detect-it)
- [The Fix](#the-fix)
  - [Option 1: AWS S3 — Block Public Access](#option-1-aws-s3--block-public-access)
  - [Option 2: Azure Blob Storage — Disable Anonymous Access](#option-2-azure-blob-storage--disable-anonymous-access)
  - [Option 3: GCP — Remove allUsers IAM Binding](#option-3-gcp--remove-allusers-iam-binding)
  - [Option 4: Enforce via IaC (Terraform)](#option-4-enforce-via-iac-terraform)
- [Verification](#verification)
- [Hardening Checklist](#hardening-checklist)
- [Real-World CVEs & Incidents](#real-world-cves--incidents)
- [References](#references)

---

## Overview

Cloud storage buckets (AWS S3, Azure Blob, GCP Cloud Storage) are among the most common sources of data breaches. A single misconfigured ACL or missing "Block Public Access" toggle can expose millions of records to the entire internet — with no authentication required.

Attackers and security researchers routinely scan for public buckets using automated tools. Once found, data is typically exfiltrated within minutes.

---

## Why It Happens

- Developers set buckets to public during testing and forget to revert
- Legacy buckets predate "Block Public Access" controls
- Misconfigured bucket policies grant `s3:GetObject` to `"Principal": "*"`
- IaC templates copied from tutorials with `acl = "public-read"`
- Third-party tools or CDN integrations require broad access that's never scoped down
- Lack of centralised visibility across accounts/subscriptions

```hcl
# Dangerously common in Terraform tutorials
resource "aws_s3_bucket" "example" {
  bucket = "my-app-assets"
  acl    = "public-read"   # ← this exposes everything in the bucket
}
```

---

## What Can Go Wrong

| Scenario | Impact |
|---|---|
| Customer PII bucket made public | GDPR/HIPAA breach, regulatory fines, reputational damage |
| Backup bucket exposed | Full database dumps downloaded by attacker |
| Internal app configs exposed | API keys, DB credentials, infrastructure details leaked |
| Logs bucket public | Access patterns, IP addresses, user behaviour exposed |
| Write access misconfigured | Attacker uploads malware, ransomware, or defacement content |

**Public bucket discovery is automated:**

```bash
# Attackers use tools like GrayhatWarfare, S3Scanner, or cloud_enum
python3 cloud_enum.py -k company-name
# Returns: https://company-name-backups.s3.amazonaws.com (OPEN)
```

---

## How to Detect It

### AWS — Check bucket public access settings

```bash
# List all S3 buckets
aws s3api list-buckets --query "Buckets[].Name" --output text

# Check public access block for each bucket
aws s3api get-public-access-block --bucket <bucket-name>

# Check bucket ACL
aws s3api get-bucket-acl --bucket <bucket-name>

# Check bucket policy for public access
aws s3api get-bucket-policy --bucket <bucket-name> | jq .
```

### AWS — Find all publicly accessible buckets at scale

```bash
# Using Prowler
prowler aws --check s3_bucket_public_access

# Using AWS Config (check compliance)
aws configservice describe-compliance-by-config-rule \
  --config-rule-names s3-bucket-public-read-prohibited
```

### Azure — Check for anonymous blob access

```bash
# List all storage accounts
az storage account list --query "[].{Name:name, RG:resourceGroup}" -o table

# Check if public access is allowed on a storage account
az storage account show \
  --name <storage-account> \
  --resource-group <rg> \
  --query "allowBlobPublicAccess"
```

### GCP — Check for public IAM bindings

```bash
# List buckets with allUsers or allAuthenticatedUsers
gsutil iam get gs://<bucket-name>

# Scan all buckets in a project
for bucket in $(gsutil ls); do
  echo "=== $bucket ==="
  gsutil iam get $bucket | grep -E "allUsers|allAuthenticatedUsers"
done
```

### Scan with ScoutSuite

```bash
# Multi-cloud audit
scout aws --report-dir ./scout-report
# Review: services → s3 → buckets → findings
```

---

## The Fix

### Option 1: AWS S3 — Block Public Access

```bash
# Block all public access at account level (recommended)
aws s3control put-public-access-block \
  --account-id <account-id> \
  --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,\
    BlockPublicPolicy=true,RestrictPublicBuckets=true

# Block public access at individual bucket level
aws s3api put-public-access-block \
  --bucket <bucket-name> \
  --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,\
    BlockPublicPolicy=true,RestrictPublicBuckets=true
```

**Remove a permissive bucket policy:**

```bash
# View current policy
aws s3api get-bucket-policy --bucket <bucket-name>

# Delete the policy if it grants public access
aws s3api delete-bucket-policy --bucket <bucket-name>
```

**Secure bucket policy (restrict to your account only):**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyPublicAccess",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::my-bucket/*",
      "Condition": {
        "StringNotEquals": {
          "aws:PrincipalAccount": "123456789012"
        }
      }
    }
  ]
}
```

### Option 2: Azure Blob Storage — Disable Anonymous Access

```bash
# Disable public blob access on storage account
az storage account update \
  --name <storage-account> \
  --resource-group <rg> \
  --allow-blob-public-access false

# Set container access level to private
az storage container set-permission \
  --name <container-name> \
  --account-name <storage-account> \
  --public-access off
```

### Option 3: GCP — Remove allUsers IAM Binding

```bash
# Remove public access from a bucket
gsutil iam ch -d allUsers gs://<bucket-name>
gsutil iam ch -d allAuthenticatedUsers gs://<bucket-name>

# Enable uniform bucket-level access (disables legacy ACLs)
gsutil uniformbucketlevelaccess set on gs://<bucket-name>
```

### Option 4: Enforce via IaC (Terraform)

```hcl
# ✅ AWS S3 — fully private bucket
resource "aws_s3_bucket" "secure" {
  bucket = "my-app-data"
}

resource "aws_s3_bucket_public_access_block" "secure" {
  bucket = aws_s3_bucket.secure.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_acl" "secure" {
  bucket = aws_s3_bucket.secure.id
  acl    = "private"
}
```

```hcl
# ✅ Azure — storage account with public access disabled
resource "azurerm_storage_account" "secure" {
  name                     = "myappstoragesecure"
  resource_group_name      = azurerm_resource_group.main.name
  location                 = azurerm_resource_group.main.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  allow_blob_public_access = false  # ← key setting
  min_tls_version          = "TLS1_2"
}
```

---

## Verification

```bash
# AWS — confirm no public buckets remain
aws s3api list-buckets --query "Buckets[].Name" --output text | \
  tr '\t' '\n' | \
  xargs -I {} aws s3api get-public-access-block --bucket {} 2>/dev/null | \
  grep -c '"BlockPublicAcls": true'

# AWS — attempt unauthenticated access (should fail)
curl -I https://<bucket-name>.s3.amazonaws.com/<object-key>
# Expected: 403 Forbidden or 400 Bad Request

# GCP — confirm no allUsers binding
gsutil iam get gs://<bucket-name> | grep -c allUsers
# Expected: 0

# Run Checkov against your Terraform
checkov -d . --check CKV_AWS_20,CKV_AWS_57
```

---

## Hardening Checklist

- [ ] "Block Public Access" enabled at AWS **account level** (not just bucket level)
- [ ] No S3 bucket ACLs set to `public-read` or `public-read-write`
- [ ] No bucket policies with `"Principal": "*"` without strict conditions
- [ ] Azure storage accounts have `allowBlobPublicAccess: false`
- [ ] GCP buckets have no `allUsers` or `allAuthenticatedUsers` IAM bindings
- [ ] Uniform bucket-level access enabled on GCP buckets
- [ ] Terraform/CloudFormation includes public access block resources
- [ ] Checkov/Prowler scans run in CI pipeline
- [ ] AWS Config rules: `s3-bucket-public-read-prohibited` and `s3-bucket-public-write-prohibited` enabled
- [ ] Regular audits scheduled — at minimum monthly

---

## Real-World CVEs & Incidents

| Incident | Year | Summary |
|---|---|---|
| Capital One breach | 2019 | Misconfigured WAF + overly permissive IAM role exposed 100M+ customer records stored in S3 |
| GoDaddy S3 exposure | 2018 | Publicly accessible S3 bucket exposed configuration data for ~31,000 GoDaddy systems |
| Twitch source code leak | 2021 | Internal data including source code leaked via misconfigured cloud storage |
| Microsoft Power Apps | 2021 | 38M records exposed across 47 organizations due to default-public Power Apps portals backed by Azure |
| Toyota Italy | 2023 | Misconfigured cloud environment exposed customer data including PII for years |

---

## References

- [AWS S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [Azure Blob Storage anonymous access](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent)
- [GCP Uniform bucket-level access](https://cloud.google.com/storage/docs/uniform-bucket-level-access)
- [Prowler — cloud security tool](https://github.com/prowler-cloud/prowler)
- [Checkov S3 checks](https://www.checkov.io/5.Policy%20Index/terraform.html)
- [MITRE T1530 — Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/)

---

*Part of the [cloud-security-problems](../) series — practical write-ups on real-world security issues companies face in cloud environments.*
