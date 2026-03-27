# ☁️ Cloud Security Problem #2 — Weak IAM Policies / Over-Permissioned Access

> **Severity:** 🔴 Critical  
> **Category:** Identity & Access Management  
> **MITRE ATT&CK:** [T1078 – Valid Accounts](https://attack.mitre.org/techniques/T1078/)  
> **CWE:** [CWE-250 – Execution with Unnecessary Privileges](https://cwe.mitre.org/data/definitions/250.html)

---

## Table of Contents

- [Overview](#overview)
- [Why It Happens](#why-it-happens)
- [What Can Go Wrong](#what-can-go-wrong)
- [How to Detect It](#how-to-detect-it)
- [The Fix](#the-fix)
  - [Option 1: Apply Least Privilege in AWS IAM](#option-1-apply-least-privilege-in-aws-iam)
  - [Option 2: Use IAM Access Analyzer](#option-2-use-iam-access-analyzer)
  - [Option 3: Azure RBAC — Scope Down Roles](#option-3-azure-rbac--scope-down-roles)
  - [Option 4: GCP — Workload Identity & Minimal Roles](#option-4-gcp--workload-identity--minimal-roles)
  - [Option 5: Enforce via IaC (Terraform)](#option-5-enforce-via-iac-terraform)
- [Verification](#verification)
- [Hardening Checklist](#hardening-checklist)
- [Real-World CVEs & Incidents](#real-world-cves--incidents)
- [References](#references)

---

## Overview

Over-permissioned IAM (Identity and Access Management) roles, users, and service accounts are one of the most exploited misconfigurations in cloud environments. Granting `AdministratorAccess` to a service account or `*:*` in a policy is the cloud equivalent of giving every employee a master key to the building.

When these accounts are compromised — through credential theft, phishing, or leaked keys — attackers inherit every permission that was granted.

---

## Why It Happens

- Teams copy `AdministratorAccess` or `PowerUserAccess` because it's faster than scoping policies
- Service accounts created with broad permissions "just in case"
- Permissions granted temporarily for debugging and never revoked
- No IAM review process — roles accumulate permissions over time
- Developers unfamiliar with IAM write `"Action": "*", "Resource": "*"` to make errors stop
- Cross-account trust policies left open to all principals

```json
// Extremely common "make it work" IAM policy
{
  "Effect": "Allow",
  "Action": "*",
  "Resource": "*"
}
```

---

## What Can Go Wrong

| Scenario | Impact |
|---|---|
| Compromised `AdministratorAccess` key | Full account takeover, data exfiltration, resource destruction |
| Over-permissioned Lambda execution role | Function can read all S3 buckets, write to any DynamoDB table |
| EC2 instance profile with broad permissions | SSRF attack against metadata service yields powerful credentials |
| Developer with prod admin access | Accidental or malicious data deletion, config changes |
| Cross-account wildcard trust | Attackers pivot from low-security account to high-security account |

---

## How to Detect It

### AWS — Find over-permissioned policies

```bash
# List all IAM users with attached policies
aws iam list-users --query "Users[].UserName" --output text | \
  tr '\t' '\n' | \
  xargs -I {} aws iam list-attached-user-policies --user-name {}

# Find users/roles with AdministratorAccess
aws iam list-entities-for-policy \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

# Find policies with wildcard actions
aws iam list-policies --scope Local --query "Policies[].Arn" \
  --output text | tr '\t' '\n' | \
  xargs -I {} aws iam get-policy-version \
    --policy-arn {} \
    --version-id $(aws iam get-policy --policy-arn {} \
      --query "Policy.DefaultVersionId" --output text) \
  | grep -B5 '"Action": "\*"'
```

### Use IAM Access Analyzer

```bash
# Create an analyzer for your account
aws accessanalyzer create-analyzer \
  --analyzer-name account-analyzer \
  --type ACCOUNT

# List all findings (external access, unused permissions)
aws accessanalyzer list-findings \
  --analyzer-arn arn:aws:access-analyzer:<region>:<account>:analyzer/account-analyzer
```

### Use Prowler for IAM checks

```bash
prowler aws --check iam_no_root_access_key \
               iam_user_no_admin_privileges \
               iam_policy_no_administrative_privileges \
               iam_role_cross_account_readonlyrole_policy
```

### Azure — Find over-privileged role assignments

```bash
# List all Owner-level role assignments
az role assignment list --all \
  --query "[?roleDefinitionName=='Owner'].{Principal:principalName, Scope:scope}" \
  -o table

# List custom roles with wildcard actions
az role definition list --custom-role-only true \
  --query "[].{Name:roleName, Actions:permissions[0].actions}" -o table
```

### GCP — Find overly permissive bindings

```bash
# List project-level IAM bindings
gcloud projects get-iam-policy <project-id> --format=json | \
  jq '.bindings[] | select(.role == "roles/owner" or .role == "roles/editor")'

# Check for primitive roles (owner/editor/viewer — should be avoided)
gcloud projects get-iam-policy <project-id> \
  --flatten="bindings[].members" \
  --format="table(bindings.role, bindings.members)" | \
  grep -E "roles/owner|roles/editor"
```

---

## The Fix

### Option 1: Apply Least Privilege in AWS IAM

**Replace wildcard policies with scoped ones:**

```json
// ❌ Before — overly permissive
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "s3:*",
    "Resource": "*"
  }]
}

// ✅ After — least privilege
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "s3:GetObject",
      "s3:PutObject"
    ],
    "Resource": "arn:aws:s3:::my-app-bucket/*"
  }]
}
```

**Use IAM Policy Generator to generate scoped policies:**

```bash
# Use the AWS Policy Generator or IAM Access Advisor
# Check last-accessed data to right-size permissions
aws iam generate-service-last-accessed-details \
  --arn arn:aws:iam::<account-id>:role/MyRole

# Get the report
aws iam get-service-last-accessed-details --job-id <job-id>
```

### Option 2: Use IAM Access Analyzer

```bash
# Generate least-privilege policy based on CloudTrail activity
aws accessanalyzer start-policy-generation \
  --policy-generation-details '{"principalArn":"arn:aws:iam::<account>:role/MyRole"}' \
  --cloud-trail-details '{
    "trails": [{"cloudTrailArn": "arn:aws:cloudtrail:<region>:<account>:trail/mytrail",
                "regions": ["us-east-1"], "allRegions": false}],
    "accessRole": "arn:aws:iam::<account>:role/AccessAnalyzerRole",
    "startTime": "2024-01-01T00:00:00Z",
    "endTime": "2024-03-01T00:00:00Z"
  }'
```

### Option 3: Azure RBAC — Scope Down Roles

```bash
# Remove Owner role, assign scoped built-in role instead
az role assignment delete \
  --assignee <user-or-sp-object-id> \
  --role Owner \
  --scope /subscriptions/<subscription-id>

# Assign least-privilege role scoped to a resource group
az role assignment create \
  --assignee <user-or-sp-object-id> \
  --role "Storage Blob Data Reader" \
  --scope /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Storage/storageAccounts/<account>
```

**Create a custom minimal role:**

```json
{
  "Name": "App Read-Only Storage",
  "Description": "Read blobs from specific container only",
  "Actions": [
    "Microsoft.Storage/storageAccounts/blobServices/containers/read",
    "Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action"
  ],
  "DataActions": [
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
  ],
  "AssignableScopes": [
    "/subscriptions/<subscription-id>/resourceGroups/<rg>"
  ]
}
```

### Option 4: GCP — Workload Identity & Minimal Roles

```bash
# Remove primitive editor role
gcloud projects remove-iam-policy-binding <project-id> \
  --member="serviceAccount:my-sa@project.iam.gserviceaccount.com" \
  --role="roles/editor"

# Grant a predefined minimal role instead
gcloud projects add-iam-policy-binding <project-id> \
  --member="serviceAccount:my-sa@project.iam.gserviceaccount.com" \
  --role="roles/storage.objectViewer"

# Use Workload Identity for GKE (no SA key files needed)
gcloud iam service-accounts add-iam-policy-binding \
  my-sa@project.iam.gserviceaccount.com \
  --role roles/iam.workloadIdentityUser \
  --member "serviceAccount:project.svc.id.goog[namespace/ksa-name]"
```

### Option 5: Enforce via IaC (Terraform)

```hcl
# ✅ AWS — scoped IAM role for Lambda
resource "aws_iam_role_policy" "lambda_minimal" {
  name = "lambda-s3-read-only"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "${aws_s3_bucket.app_data.arn}/*"
    }]
  })
}
```

---

## Verification

```bash
# AWS — verify no users have admin access (expect empty or just break-glass)
aws iam list-entities-for-policy \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess \
  --entity-filter User

# AWS — check for unused credentials (>90 days)
aws iam generate-credential-report
aws iam get-credential-report --query "Content" --output text | base64 -d | \
  awk -F',' '$NF > 90 {print $1, $NF}' 

# Run Prowler IAM checks
prowler aws -g iam

# Checkov for IaC policies
checkov -d . --check CKV_AWS_40,CKV_AWS_62
```

---

## Hardening Checklist

- [ ] No human IAM users with `AdministratorAccess` (use break-glass accounts with MFA only)
- [ ] All service accounts / roles follow least privilege
- [ ] No inline `"Action": "*"` or `"Resource": "*"` in custom policies
- [ ] IAM Access Analyzer enabled in all regions
- [ ] Credential report reviewed monthly — disable unused users/keys
- [ ] MFA enforced for all human IAM users
- [ ] No long-lived access keys for service accounts — use IAM roles/instance profiles
- [ ] Cross-account trust policies locked to specific principal ARNs
- [ ] GCP: No primitive roles (Owner/Editor) assigned to service accounts
- [ ] Azure: No service principals with Owner at subscription scope
- [ ] IAM policy changes go through code review (IaC + GitOps)
- [ ] Prowler/ScoutSuite IAM checks in CI pipeline

---

## Real-World CVEs & Incidents

| Incident | Year | Summary |
|---|---|---|
| Capital One | 2019 | Over-permissioned EC2 role allowed SSRF exploit to access S3 buckets containing 100M+ records |
| Uber breach | 2022 | Attacker used MFA fatigue then found hard-coded admin credentials in internal wiki |
| Microsoft SolarWinds fallout | 2020 | Over-permissioned OAuth apps used to access email and cloud data across tenants |
| Slack GitHub token leak | 2022 | Over-permissioned GitHub token exposed via third-party vendor gave access to Slack private repos |
| Toyota connected car platform | 2023 | Misconfigured access control key exposed vehicle location data for 2M customers for a decade |

---

## References

- [AWS IAM Best Practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html)
- [Azure RBAC best practices](https://learn.microsoft.com/en-us/azure/role-based-access-control/best-practices)
- [GCP IAM best practices](https://cloud.google.com/iam/docs/using-iam-securely)
- [Prowler IAM checks](https://github.com/prowler-cloud/prowler)
- [MITRE T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/)

---

*Part of the [cloud-security-problems](../) series — practical write-ups on real-world security issues companies face in cloud environments.*
