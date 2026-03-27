# ☁️ Cloud Security Problem #10 — Account Hijacking (Phishing, Credential Theft)

> **Severity:** 🔴 Critical  
> **Category:** Identity & Access Management  
> **MITRE ATT&CK:** [T1586 – Compromise Accounts](https://attack.mitre.org/techniques/T1586/)  
> **CWE:** [CWE-287 – Improper Authentication](https://cwe.mitre.org/data/definitions/287.html)

---

## Table of Contents

- [Overview](#overview)
- [Why It Happens](#why-it-happens)
- [What Can Go Wrong](#what-can-go-wrong)
- [How to Detect It](#how-to-detect-it)
- [The Fix](#the-fix)
  - [Option 1: Enforce MFA Everywhere](#option-1-enforce-mfa-everywhere)
  - [Option 2: Phishing-Resistant MFA (FIDO2 / Hardware Keys)](#option-2-phishing-resistant-mfa-fido2--hardware-keys)
  - [Option 3: Conditional Access & Zero Trust](#option-3-conditional-access--zero-trust)
  - [Option 4: Protect the Root / Break-Glass Account](#option-4-protect-the-root--break-glass-account)
  - [Option 5: Detect and Respond to Suspicious Logins](#option-5-detect-and-respond-to-suspicious-logins)
- [Verification](#verification)
- [Hardening Checklist](#hardening-checklist)
- [Real-World CVEs & Incidents](#real-world-cves--incidents)
- [References](#references)

---

## Overview

Cloud account hijacking through phishing, credential stuffing, MFA fatigue, and stolen session tokens is the leading cause of cloud account takeover. A single compromised privileged account can give an attacker full control of your cloud environment — spinning up infrastructure, exfiltrating data, or destroying resources entirely.

Cloud credentials are high-value targets because they unlock everything: compute, storage, databases, DNS, billing. Unlike on-premises compromises, cloud account takeover can happen from anywhere in the world within seconds of credential theft.

---

## Why It Happens

- MFA not enforced — password-only authentication on cloud console
- Weak or reused passwords cracked via credential stuffing
- MFA fatigue attacks — attackers spam push notifications until user approves
- TOTP/SMS MFA bypassed via real-time phishing (evilginx, Modlishka)
- SSO session tokens stolen via XSS or malicious browser extensions
- Root account used for day-to-day operations (single point of failure)
- No conditional access — logins allowed from any IP, any country
- Third-party SaaS apps granted excessive OAuth permissions to cloud accounts

```bash
# Root account with no MFA — instant critical finding
aws iam get-account-summary | grep AccountMFAEnabled
# "AccountMFAEnabled": 0  ← critical: root has no MFA
```

---

## What Can Go Wrong

| Scenario | Impact |
|---|---|
| Admin account phished | Full cloud account takeover — data exfiltration, resource destruction |
| Root account compromised | Cannot be locked out by SCPs — total account control |
| MFA fatigue attack succeeds | Attacker approved by exhausted user — admin access granted |
| Developer account hijacked | Lateral movement into production via CI/CD, dev access to prod |
| OAuth app overpermissioned | Third-party compromise cascades to your cloud environment |
| Session token stolen | Bypass MFA entirely — attacker has live authenticated session |

---

## How to Detect It

### AWS — Check MFA status

```bash
# Check root MFA status
aws iam get-account-summary \
  --query "SummaryMap.AccountMFAEnabled"
# Expected: 1 (enabled). 0 = critical finding

# Find all IAM users without MFA
aws iam generate-credential-report
aws iam get-credential-report --query Content --output text | base64 -d | \
  awk -F',' '$8 == "false" {print $1, "NO MFA"}'

# Find users with console access but no MFA
aws iam list-users --query "Users[].UserName" --output text | \
  tr '\t' '\n' | while read user; do
    mfa=$(aws iam list-mfa-devices --user-name $user --query "MFADevices" --output text)
    if [ -z "$mfa" ]; then
      login=$(aws iam get-login-profile --user-name $user 2>/dev/null)
      if [ -n "$login" ]; then
        echo "NO MFA + CONSOLE ACCESS: $user"
      fi
    fi
  done
```

### Prowler — MFA checks

```bash
prowler aws --check iam_root_mfa_enabled \
               iam_user_mfa_enabled_console_access \
               iam_no_root_access_key \
               iam_password_policy_minimum_length_14
```

### Detect suspicious logins in CloudTrail

```bash
# Look for logins from new/unusual locations
aws logs filter-log-events \
  --log-group-name "CloudTrail/DefaultLogGroup" \
  --filter-pattern '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed = "No") }'

# Look for root account usage
aws logs filter-log-events \
  --log-group-name "CloudTrail/DefaultLogGroup" \
  --filter-pattern '{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS }'
```

### Azure — Check Conditional Access and MFA

```bash
# Check if MFA is registered for all users (requires Azure AD P1)
az ad user list --query "[].{UPN:userPrincipalName}" -o table

# List Conditional Access policies
az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" | \
  jq '.value[] | {Name:.displayName, State:.state}'

# Check risky sign-ins (requires Azure AD P2)
az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/identityProtection/riskyUsers" | \
  jq '.value[] | select(.riskLevel != "none")'
```

---

## The Fix

### Option 1: Enforce MFA Everywhere

**AWS — IAM policy requiring MFA for all actions:**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyAllExceptMFAActions",
      "Effect": "Deny",
      "NotAction": [
        "iam:CreateVirtualMFADevice",
        "iam:EnableMFADevice",
        "iam:GetUser",
        "iam:ListMFADevices",
        "iam:ListVirtualMFADevices",
        "iam:ResyncMFADevice",
        "sts:GetSessionToken"
      ],
      "Resource": "*",
      "Condition": {
        "BoolIfExists": {
          "aws:MultiFactorAuthPresent": "false"
        }
      }
    }
  ]
}
```

**AWS Organizations SCP — enforce MFA at org level:**

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyWithoutMFA",
    "Effect": "Deny",
    "Action": "*",
    "Resource": "*",
    "Condition": {
      "BoolIfExists": {
        "aws:MultiFactorAuthPresent": "false"
      },
      "ArnNotLike": {
        "aws:PrincipalARN": [
          "arn:aws:iam::*:role/BreakGlassRole",
          "arn:aws:iam::*:role/TerraformExecutionRole"
        ]
      }
    }
  }]
}
```

### Option 2: Phishing-Resistant MFA (FIDO2 / Hardware Keys)

TOTP apps and SMS can be phished in real time. FIDO2 hardware keys (YubiKey, Google Titan) cannot — they bind to the origin domain and will not respond on phishing sites.

```bash
# AWS — register a FIDO2 security key for an IAM user
# (Done via AWS Console: IAM → User → Security credentials → MFA → Passkey or Security key)

# Enforce only phishing-resistant MFA via IAM condition
{
  "Condition": {
    "StringEquals": {
      "aws:RequestedRegion": "us-east-1"
    },
    "NumericLessThan": {
      "aws:MultiFactorAuthAge": "3600"
    },
    "StringLike": {
      "aws:MultiFactorAuthContext": "mfa:fido"  
    }
  }
}
```

**Enforce FIDO2 in Azure:**

```bash
# Require phishing-resistant MFA for privileged roles via Conditional Access
az rest --method PATCH \
  --uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/<policy-id>" \
  --body '{
    "grantControls": {
      "operator": "AND",
      "builtInControls": [],
      "authenticationStrength": {
        "id": "00000000-0000-0000-0000-000000000004"
      }
    }
  }'
# Authentication strength ID 00000000-0000-0000-0000-000000000004 = Phishing-resistant MFA
```

### Option 3: Conditional Access & Zero Trust

**AWS — restrict console access to corporate IP/VPN:**

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyNonCorporateIP",
    "Effect": "Deny",
    "Action": "aws-portal:*",
    "Resource": "*",
    "Condition": {
      "NotIpAddress": {
        "aws:SourceIp": [
          "203.0.113.0/24",   // corporate office IP range
          "198.51.100.0/24"   // VPN exit IP range
        ]
      },
      "Bool": {
        "aws:ViaAWSService": "false"
      }
    }
  }]
}
```

**Azure Conditional Access policy (Terraform):**

```hcl
resource "azuread_conditional_access_policy" "require_mfa_all_users" {
  display_name = "Require MFA for all users"
  state        = "enabled"

  conditions {
    users {
      included_users = ["All"]
      excluded_users = [azuread_user.break_glass.object_id]
    }
    applications {
      included_applications = ["All"]
    }
    locations {
      included_locations = ["All"]
      excluded_locations = ["AllTrusted"]  # corporate offices
    }
    sign_in_risk_levels = ["medium", "high"]
  }

  grant_controls {
    operator          = "AND"
    built_in_controls = ["mfa", "compliantDevice"]
  }
}
```

### Option 4: Protect the Root / Break-Glass Account

```bash
# AWS root account best practices:

# 1. Remove root access keys if any exist
aws iam delete-access-key \
  --access-key-id <root-key-id>
# (Must be done via console if CLI access is unavailable)

# 2. Enable hardware MFA on root (via console only)
#    IAM → Root account → MFA → Hardware TOTP or FIDO2

# 3. Set up alerting for any root account usage
aws cloudwatch put-metric-alarm \
  --alarm-name RootAccountUsage \
  --metric-name RootAccountUsageCount \
  --namespace CloudTrailMetrics \
  --statistic Sum \
  --period 300 \
  --threshold 1 \
  --comparison-operator GreaterThanOrEqualToThreshold \
  --alarm-actions arn:aws:sns:us-east-1:<account>:SecurityAlerts \
  --evaluation-periods 1

# 4. Store root credentials in a physical safe — not in any password manager
# 5. Test root access annually — confirm hardware MFA works
```

### Option 5: Detect and Respond to Suspicious Logins

```python
# Lambda function triggered by CloudTrail → EventBridge → SNS
import boto3
import json

def lambda_handler(event, context):
    detail = event["detail"]
    
    # Alert on login from new country
    if detail.get("eventName") == "ConsoleLogin":
        user = detail["userIdentity"].get("userName", "Unknown")
        ip = detail["sourceIPAddress"]
        mfa_used = detail.get("additionalEventData", {}).get("MFAUsed")
        
        if mfa_used == "No":
            alert(f"ALERT: Console login WITHOUT MFA by {user} from {ip}")
        
        # Check if IP is in known-good list
        known_ips = get_known_ips(user)  # fetch from DynamoDB
        if ip not in known_ips:
            alert(f"ALERT: Login from NEW IP {ip} by {user}")
    
    # Alert on root usage
    if detail.get("userIdentity", {}).get("type") == "Root":
        alert(f"CRITICAL: Root account used — event: {detail.get('eventName')}")

def alert(message):
    sns = boto3.client("sns")
    sns.publish(
        TopicArn="arn:aws:sns:us-east-1:123456789012:SecurityAlerts",
        Message=message,
        Subject="Cloud Security Alert"
    )
```

---

## Verification

```bash
# 1. Confirm root MFA is enabled
aws iam get-account-summary | jq '.SummaryMap.AccountMFAEnabled'
# Expected: 1

# 2. Confirm no root access keys
aws iam get-account-summary | jq '.SummaryMap.AccountAccessKeysPresent'
# Expected: 0

# 3. Find any console users without MFA
aws iam get-credential-report --query Content --output text | \
  base64 -d | awk -F',' 'NR>1 && $4=="true" && $8=="false" {print $1}'
# Expected: empty (no users)

# 4. Confirm MFA enforcement policy is attached
aws iam list-policies --scope Local \
  --query "Policies[?PolicyName=='DenyWithoutMFA']"

# 5. Test — attempt AWS CLI action without MFA session
aws s3 ls  # Should fail with AccessDenied if MFA policy is enforced
```

---

## Hardening Checklist

- [ ] Root account MFA enabled with hardware key (FIDO2 or hardware TOTP)
- [ ] Root account access keys deleted
- [ ] Root account used for < 5 operations per year — alert on every use
- [ ] All IAM users with console access have MFA enabled
- [ ] SCP or IAM policy denies all actions without MFA present
- [ ] Phishing-resistant MFA (FIDO2) enforced for all privileged roles
- [ ] Conditional Access restricts logins to known IPs / corporate VPN
- [ ] Password policy: 14+ characters, no reuse, rotation not required (use MFA instead)
- [ ] No shared accounts — every human has their own IAM user/identity
- [ ] AWS GuardDuty enabled — detects compromised credentials automatically
- [ ] CloudWatch alarm on root usage, MFA-less logins, logins from new countries
- [ ] Session duration limits set — temporary credentials expire in ≤ 8 hours
- [ ] Break-glass procedure documented — how to respond if admin account compromised
- [ ] Azure Identity Protection / Entra ID risky sign-ins reviewed weekly

---

## Real-World CVEs & Incidents

| Incident | Year | Summary |
|---|---|---|
| Uber breach | 2022 | Attacker bought contractor credentials on dark web, then used MFA fatigue (push spam) to gain access |
| Okta breach | 2022 | Phishing attack on a support engineer — attackers accessed customer tenants |
| LastPass breach | 2022 | Threat actor used credentials from a previous breach to authenticate as a DevOps engineer |
| Cloudflare phishing | 2022 | Sophisticated real-time phishing bypassed TOTP MFA — blocked only because they use FIDO2 hardware keys |
| MGM Resorts | 2023 | Social engineering via LinkedIn → IT help desk → admin account reset → $100M+ disruption |
| Microsoft Storm-0558 | 2023 | Forged authentication tokens used to access Exchange Online accounts of US government agencies |

---

## References

- [AWS MFA enforcement guide](https://docs.aws.amazon.com/IAM/latest/UserGuide/tutorial_users-self-manage-mfa-and-creds.html)
- [AWS IAM root account best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html)
- [FIDO2 / Passkeys overview](https://fidoalliance.org/fido2/)
- [Azure Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview)
- [MFA fatigue attacks explained](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf)
- [MITRE T1586 — Compromise Accounts](https://attack.mitre.org/techniques/T1586/)

---

*Part of the [cloud-security-problems](../) series — practical write-ups on real-world security issues companies face in cloud environments.*
