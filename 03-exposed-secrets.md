# ☁️ Cloud Security Problem #3 — Exposed Secrets (API Keys, Tokens, Credentials)

> **Severity:** 🔴 Critical  
> **Category:** Secrets Management  
> **MITRE ATT&CK:** [T1552 – Unsecured Credentials](https://attack.mitre.org/techniques/T1552/)  
> **CWE:** [CWE-798 – Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html)

---

## Table of Contents

- [Overview](#overview)
- [Why It Happens](#why-it-happens)
- [What Can Go Wrong](#what-can-go-wrong)
- [How to Detect It](#how-to-detect-it)
- [The Fix](#the-fix)
  - [Option 1: Rotate & Revoke Immediately](#option-1-rotate--revoke-immediately)
  - [Option 2: Use a Secrets Manager](#option-2-use-a-secrets-manager)
  - [Option 3: Pre-commit Hooks & CI Scanning](#option-3-pre-commit-hooks--ci-scanning)
  - [Option 4: Environment Variables (safely)](#option-4-environment-variables-safely)
  - [Option 5: Use IRSA / Workload Identity (no secrets at all)](#option-5-use-irsa--workload-identity-no-secrets-at-all)
- [Verification](#verification)
- [Hardening Checklist](#hardening-checklist)
- [Real-World CVEs & Incidents](#real-world-cves--incidents)
- [References](#references)

---

## Overview

Hard-coded API keys, tokens, and credentials in source code, config files, Docker images, or CI/CD logs are one of the fastest paths to a cloud breach. GitHub's secret scanning detects millions of exposed credentials every year. Once a secret appears in a public repository — even for seconds — it is considered compromised, as automated bots scan for new commits within seconds of publication.

---

## Why It Happens

- Developers hard-code credentials for local development and accidentally commit them
- Credentials copied into CI/CD environment variables that are then echoed in logs
- Docker images built with secrets baked into layers
- Secrets committed in `config.yml`, `.env`, or `appsettings.json` files
- Copy-paste from internal wikis that contain real credentials
- Git history not cleaned after secret removal

```python
# Dangerously common — appears in thousands of repos
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
DATABASE_URL = "postgresql://admin:SuperSecret123@prod-db.example.com/mydb"
```

---

## What Can Go Wrong

| Scenario | Impact |
|---|---|
| AWS key committed to public GitHub | Attackers spin up EC2 fleets for crypto mining within minutes |
| Stripe/payment API key exposed | Fraudulent charges, financial loss, PCI compliance failure |
| Database credentials in Docker image | Any image puller gains direct database access |
| Internal token in CI logs | Lateral movement across internal systems |
| OAuth client secret exposed | Impersonation of your application, account takeover |

---

## How to Detect It

### Scan git history with truffleHog

```bash
# Scan entire git history of a repo
trufflehog git https://github.com/myorg/myrepo --only-verified

# Scan local repo including full history
trufflehog git file://. --only-verified

# Scan a Docker image for embedded secrets
trufflehog docker --image myapp:latest
```

### Scan with gitleaks

```bash
# Install gitleaks
brew install gitleaks

# Scan current repo
gitleaks detect --source . -v

# Scan git history
gitleaks detect --source . --log-opts="--all" -v
```

### Check Docker image layers

```bash
# Inspect image layers for secrets
docker history --no-trunc myapp:latest

# Use dive to explore filesystem layer by layer
dive myapp:latest

# Scan image with truffleHog
trufflehog docker --image myapp:latest --only-verified
```

### Search current codebase for common patterns

```bash
# Quick grep for common secret patterns
grep -rE "(AKIA[0-9A-Z]{16}|password\s*=\s*['\"][^'\"]+['\"]|secret\s*=\s*['\"][^'\"]+['\"])" \
  --include="*.py" --include="*.js" --include="*.yaml" --include="*.env" .

# Find .env files that may have been committed
git log --all --full-history -- "**/.env"
```

### AWS — Check for exposed keys with GuardDuty

```bash
# GuardDuty automatically detects anomalous API calls from leaked keys
# Enable GuardDuty if not already
aws guardduty create-detector --enable

# List findings related to credential exposure
aws guardduty list-findings \
  --detector-id <detector-id> \
  --finding-criteria '{"Criterion":{"type":{"Eq":["UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration"]}}}'
```

---

## The Fix

### Option 1: Rotate & Revoke Immediately

If a secret has been exposed, assume it is already compromised. Rotate first, investigate second.

```bash
# AWS — deactivate and delete exposed access key immediately
aws iam update-access-key \
  --access-key-id AKIAIOSFODNN7EXAMPLE \
  --status Inactive

aws iam delete-access-key \
  --access-key-id AKIAIOSFODNN7EXAMPLE

# Create a new key
aws iam create-access-key --user-name <username>

# Remove secret from git history (AFTER rotating)
git filter-repo --path-glob '*.env' --invert-paths
# OR use BFG Repo Cleaner
bfg --delete-files .env
git push --force --all
```

> ⚠️ Removing from git history does not help if the secret was already public. Always rotate first.

### Option 2: Use a Secrets Manager

**AWS Secrets Manager:**

```python
# ❌ Before — hard-coded
DB_PASSWORD = "SuperSecret123"

# ✅ After — fetched from Secrets Manager at runtime
import boto3
import json

def get_secret(secret_name):
    client = boto3.client("secretsmanager", region_name="us-east-1")
    response = client.get_secret_value(SecretId=secret_name)
    return json.loads(response["SecretString"])

db_config = get_secret("prod/myapp/db")
DB_PASSWORD = db_config["password"]
```

**Store and retrieve with CLI:**

```bash
# Store a secret
aws secretsmanager create-secret \
  --name "prod/myapp/db" \
  --secret-string '{"username":"admin","password":"SuperSecret123"}'

# Retrieve in code or scripts
aws secretsmanager get-secret-value \
  --secret-id "prod/myapp/db" \
  --query SecretString --output text | jq -r .password
```

**Azure Key Vault:**

```python
from azure.keyvault.secrets import SecretClient
from azure.identity import DefaultAzureCredential

client = SecretClient(
    vault_url="https://my-vault.vault.azure.net/",
    credential=DefaultAzureCredential()
)

db_password = client.get_secret("db-password").value
```

**GCP Secret Manager:**

```python
from google.cloud import secretmanager

def get_secret(project_id, secret_id):
    client = secretmanager.SecretManagerServiceClient()
    name = f"projects/{project_id}/secrets/{secret_id}/versions/latest"
    response = client.access_secret_version(request={"name": name})
    return response.payload.data.decode("UTF-8")

db_password = get_secret("my-project", "db-password")
```

### Option 3: Pre-commit Hooks & CI Scanning

```bash
# Install pre-commit
pip install pre-commit

# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.18.0
    hooks:
      - id: gitleaks

  - repo: https://github.com/Yelp/detect-secrets
    rev: v1.4.0
    hooks:
      - id: detect-secrets
        args: ['--baseline', '.secrets.baseline']
```

```bash
# Install hooks
pre-commit install

# Run manually
pre-commit run --all-files
```

**GitHub Actions — scan on every PR:**

```yaml
name: Secret Scanning
on: [pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # full history

      - name: TruffleHog scan
        uses: trufflesecurity/trufflehog@main
        with:
          path: ./
          base: ${{ github.event.repository.default_branch }}
          head: HEAD
          extra_args: --only-verified
```

### Option 4: Environment Variables (safely)

```bash
# ✅ Use environment variables — never commit the values
# .env.example (safe to commit — no real values)
DATABASE_URL=postgresql://user:password@host/dbname
AWS_ACCESS_KEY_ID=your-key-here

# .env (never commit — add to .gitignore)
DATABASE_URL=postgresql://admin:RealSecret@prod-db.example.com/mydb

# .gitignore
.env
.env.local
.env.*.local
```

```yaml
# GitHub Actions — use encrypted secrets, not hard-coded values
jobs:
  deploy:
    steps:
      - name: Deploy
        env:
          DB_PASSWORD: ${{ secrets.DB_PASSWORD }}
          AWS_SECRET_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
        run: ./deploy.sh
```

### Option 5: Use IRSA / Workload Identity (no secrets at all)

The best secret is no secret.

```hcl
# AWS — IRSA (IAM Roles for Service Accounts) in EKS
# No AWS keys needed in the application at all
resource "aws_iam_role" "app_role" {
  name = "my-app-role"
  assume_role_policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.eks.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${aws_iam_openid_connect_provider.eks.url}:sub" = "system:serviceaccount:default:my-app-sa"
        }
      }
    }]
  })
}
```

---

## Verification

```bash
# Confirm no secrets in current codebase
gitleaks detect --source . -v --no-git
# Expected: 0 findings

# Confirm no secrets in git history
trufflehog git file://. --only-verified
# Expected: No verified secrets found

# Confirm old key is inactive
aws iam get-access-key-last-used --access-key-id AKIAIOSFODNN7EXAMPLE
# Status should show Inactive

# Check GitHub secret scanning alerts (if repo is on GitHub)
gh api repos/:owner/:repo/secret-scanning/alerts
```

---

## Hardening Checklist

- [ ] `.env` and all credential files in `.gitignore`
- [ ] pre-commit hook with gitleaks/detect-secrets installed on all developer machines
- [ ] GitHub/GitLab secret scanning enabled on all repositories
- [ ] CI pipeline includes truffleHog or gitleaks scan
- [ ] No hard-coded credentials in Dockerfiles or docker-compose.yml
- [ ] AWS Secrets Manager / Azure Key Vault / GCP Secret Manager used for all secrets
- [ ] No long-lived IAM access keys — use instance profiles, IRSA, Workload Identity
- [ ] Secret rotation enabled (automatic where possible)
- [ ] Developers trained — never put real secrets in code, comments, or wikis
- [ ] Incident runbook exists: what to do if a secret is exposed
- [ ] All exposed secrets rotated immediately — not "after investigation"

---

## Real-World CVEs & Incidents

| Incident | Year | Summary |
|---|---|---|
| Uber data breach | 2016 | AWS keys hard-coded in GitHub repo gave attackers access to S3 buckets with 57M user records |
| Samsung GitHub leak | 2019 | Internal source code and AWS, GitHub, Slack, and Samsung keys leaked from a public GitHub repo |
| Twitch breach | 2021 | Includes source code — reportedly contained hard-coded internal tokens and credentials |
| Codecov supply chain | 2021 | Bash uploader script modified to exfiltrate CI environment variables (tokens, keys) to attacker |
| Mercedes-Benz | 2023 | GitHub token in public repo granted read access to entire internal GitHub Enterprise instance |

---

## References

- [truffleHog — secrets scanner](https://github.com/trufflesecurity/trufflehog)
- [gitleaks — secrets scanner](https://github.com/gitleaks/gitleaks)
- [AWS Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html)
- [Azure Key Vault](https://learn.microsoft.com/en-us/azure/key-vault/general/overview)
- [GCP Secret Manager](https://cloud.google.com/secret-manager/docs/overview)
- [GitHub Secret Scanning](https://docs.github.com/en/code-security/secret-scanning/about-secret-scanning)
- [MITRE T1552 — Unsecured Credentials](https://attack.mitre.org/techniques/T1552/)

---

*Part of the [cloud-security-problems](../) series — practical write-ups on real-world security issues companies face in cloud environments.*
