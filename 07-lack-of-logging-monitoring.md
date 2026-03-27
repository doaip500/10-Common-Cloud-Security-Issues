# ☁️ Cloud Security Problem #7 — Lack of Logging and Monitoring

> **Severity:** 🟠 High  
> **Category:** Observability & Detection  
> **MITRE ATT&CK:** [T1562 – Impair Defenses](https://attack.mitre.org/techniques/T1562/)  
> **CWE:** [CWE-778 – Insufficient Logging](https://cwe.mitre.org/data/definitions/778.html)

---

## Table of Contents

- [Overview](#overview)
- [Why It Happens](#why-it-happens)
- [What Can Go Wrong](#what-can-go-wrong)
- [How to Detect It](#how-to-detect-it)
- [The Fix](#the-fix)
  - [Option 1: Enable AWS CloudTrail & GuardDuty](#option-1-enable-aws-cloudtrail--guardduty)
  - [Option 2: Enable Azure Monitor & Defender for Cloud](#option-2-enable-azure-monitor--defender-for-cloud)
  - [Option 3: GCP Cloud Audit Logs & Security Command Center](#option-3-gcp-cloud-audit-logs--security-command-center)
  - [Option 4: Centralised SIEM with Alerts](#option-4-centralised-siem-with-alerts)
  - [Option 5: Kubernetes Audit Logging](#option-5-kubernetes-audit-logging)
- [Verification](#verification)
- [Hardening Checklist](#hardening-checklist)
- [Real-World CVEs & Incidents](#real-world-cves--incidents)
- [References](#references)

---

## Overview

Without comprehensive logging and alerting, security incidents go undetected for weeks or months. The average time to detect a breach is over 200 days — largely because organisations lack the visibility to spot anomalous activity. Cloud environments generate enormous volumes of events across IAM, network, application, and infrastructure layers — all of which need to be captured, retained, and monitored.

---

## Why It Happens

- Logging seen as a cost centre — storage and processing fees for log data
- CloudTrail / Audit Logs enabled in some regions but not others
- Logs captured but no alerts configured — nobody reads them
- Log retention too short — evidence gone before an investigation starts
- No SIEM or centralised log aggregation — logs siloed per service
- GuardDuty/Defender for Cloud not enabled because "we'll set it up later"

```bash
# How many organisations look when asked if they have audit logging:
aws cloudtrail describe-trails
# Returns: { "trailList": [] }  ← no trails configured at all
```

---

## What Can Go Wrong

| Scenario | Impact |
|---|---|
| No CloudTrail | IAM changes, data access, config changes invisible to security team |
| Logs not retained long enough | Breach discovered after logs already deleted — no forensic evidence |
| No alerting on root account login | Root account used by attacker goes unnoticed |
| No GuardDuty | Cryptocurrency mining, credential exfiltration, port scanning undetected |
| Attacker disables logging | Covers tracks — you have no record of what they did |
| No VPC Flow Logs | Lateral movement and data exfiltration invisible at network level |

---

## How to Detect It

### AWS — Check what's missing

```bash
# Check CloudTrail status
aws cloudtrail describe-trails --include-shadow-trails
aws cloudtrail get-trail-status --name <trail-name>

# Check if CloudTrail is logging in all regions
aws cloudtrail describe-trails --query "trailList[?IsMultiRegionTrail==\`false\`]"

# Check GuardDuty status
aws guardduty list-detectors
# Empty list = GuardDuty not enabled

# Check VPC Flow Logs
aws ec2 describe-flow-logs
# Empty = no flow logs

# Check Config
aws configservice describe-configuration-recorders
```

### Use Prowler to audit logging

```bash
prowler aws --check cloudtrail_multi_region_enabled \
               guardduty_is_enabled \
               vpc_flow_logs_enabled \
               securityhub_enabled \
               config_recorder_all_regions_enabled
```

### Azure — Check monitoring gaps

```bash
# Check if Activity Log diagnostic settings exist
az monitor diagnostic-settings list --resource /subscriptions/<sub-id>

# Check if Defender for Cloud is enabled
az security auto-provisioning-setting list

# Check if Log Analytics workspace exists
az monitor log-analytics workspace list -o table
```

### GCP — Check audit log configuration

```bash
# Check audit log configuration for a project
gcloud projects get-iam-policy <project-id> --format=json | \
  jq '.auditConfigs'

# Check if Security Command Center is enabled
gcloud scc sources list --organization=<org-id>
```

---

## The Fix

### Option 1: Enable AWS CloudTrail & GuardDuty

```bash
# Enable CloudTrail — all regions, all management events
aws s3api create-bucket \
  --bucket my-cloudtrail-logs-<account-id> \
  --region us-east-1

aws cloudtrail create-trail \
  --name org-trail \
  --s3-bucket-name my-cloudtrail-logs-<account-id> \
  --is-multi-region-trail \
  --enable-log-file-validation \
  --include-global-service-events

aws cloudtrail start-logging --name org-trail

# Enable GuardDuty
aws guardduty create-detector --enable --finding-publishing-frequency FIFTEEN_MINUTES

# Enable Security Hub
aws securityhub enable-security-hub --enable-default-standards
```

**Critical CloudWatch alarms:**

```hcl
# Terraform — alert on root account usage
resource "aws_cloudwatch_metric_alarm" "root_login" {
  alarm_name          = "root-account-usage"
  alarm_description   = "Root account login or API call detected"
  metric_name         = "RootAccountUsage"
  namespace           = "CloudTrailMetrics"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

# Alert on IAM policy changes
resource "aws_cloudwatch_log_metric_filter" "iam_changes" {
  name           = "IAMPolicyChanges"
  pattern        = "{ ($.eventName = DeleteGroupPolicy) || ($.eventName = DeleteRolePolicy) || ($.eventName = PutGroupPolicy) || ($.eventName = PutRolePolicy) || ($.eventName = AttachGroupPolicy) }"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name

  metric_transformation {
    name      = "IAMPolicyChanges"
    namespace = "CloudTrailMetrics"
    value     = "1"
  }
}
```

### Option 2: Enable Azure Monitor & Defender for Cloud

```bash
# Enable Defender for Cloud on all resource types
az security pricing create --name VirtualMachines --tier Standard
az security pricing create --name StorageAccounts --tier Standard
az security pricing create --name SqlServers --tier Standard
az security pricing create --name KeyVaults --tier Standard
az security pricing create --name KubernetesService --tier Standard

# Create Log Analytics workspace
az monitor log-analytics workspace create \
  --resource-group security-rg \
  --workspace-name central-security-logs \
  --location eastus \
  --retention-time 90

# Enable Activity Log diagnostic setting
az monitor diagnostic-settings create \
  --name subscription-activity-logs \
  --subscription <subscription-id> \
  --workspace <log-analytics-workspace-id> \
  --logs '[{"category":"Administrative","enabled":true},
           {"category":"Security","enabled":true},
           {"category":"Alert","enabled":true},
           {"category":"Policy","enabled":true}]'
```

### Option 3: GCP Cloud Audit Logs & Security Command Center

```bash
# Enable data access audit logs for all services
gcloud projects set-iam-policy <project-id> policy.json
# policy.json should include:
# "auditConfigs": [{"service": "allServices", "auditLogConfigs": [
#   {"logType": "ADMIN_READ"}, {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}
# ]}]

# Enable Security Command Center
gcloud scc settings update --organization=<org-id> \
  --enable-asset-discovery

# Export logs to BigQuery for long-term retention and analysis
gcloud logging sinks create security-audit-sink \
  bigquery.googleapis.com/projects/<project>/datasets/security_logs \
  --log-filter='protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog"'
```

### Option 4: Centralised SIEM with Alerts

**Key alerts every cloud environment should have:**

```yaml
# Example alert rules (SIEM-agnostic)
alerts:
  - name: Root Account Usage
    severity: CRITICAL
    condition: cloudtrail.userIdentity.type == "Root"
    notify: pagerduty, slack-security

  - name: IAM Key Created Outside IaC
    severity: HIGH
    condition: cloudtrail.eventName == "CreateAccessKey" AND NOT ci_pipeline_ip
    notify: slack-security

  - name: Security Group Modified
    severity: MEDIUM
    condition: cloudtrail.eventName IN ["AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress"]
    notify: slack-security

  - name: CloudTrail Disabled
    severity: CRITICAL
    condition: cloudtrail.eventName == "StopLogging"
    notify: pagerduty, slack-security, email

  - name: S3 Bucket Made Public
    severity: CRITICAL
    condition: cloudtrail.eventName == "PutBucketAcl" AND request.publicACL == true
    notify: pagerduty

  - name: Unusual API Call Volume
    severity: HIGH
    condition: api_calls_per_minute > 3x_baseline for user
    notify: slack-security

  - name: Login from New Country
    severity: HIGH
    condition: login.country NOT IN user.known_countries
    notify: slack-security, email-user
```

### Option 5: Kubernetes Audit Logging

```yaml
# Kubernetes audit policy — capture security-relevant events
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  # Log all requests to secrets at RequestResponse level
  - level: RequestResponse
    resources:
    - group: ""
      resources: ["secrets"]

  # Log exec into pods
  - level: RequestResponse
    verbs: ["create"]
    resources:
    - group: ""
      resources: ["pods/exec", "pods/attach"]

  # Log RBAC changes
  - level: RequestResponse
    resources:
    - group: "rbac.authorization.k8s.io"
      resources: ["clusterroles", "clusterrolebindings", "roles", "rolebindings"]

  # Log node changes
  - level: Metadata
    resources:
    - group: ""
      resources: ["nodes"]

  # Default — metadata only for everything else
  - level: Metadata
```

---

## Verification

```bash
# 1. Confirm CloudTrail is active and multi-region
aws cloudtrail get-trail-status --name org-trail | grep IsLogging
# Expected: "IsLogging": true

# 2. Confirm GuardDuty has findings (or no findings — both mean it's running)
aws guardduty list-findings --detector-id <id>
# No error = GuardDuty is enabled

# 3. Confirm VPC Flow Logs enabled
aws ec2 describe-flow-logs --query "FlowLogs[?FlowLogStatus=='ACTIVE']"

# 4. Test alerting — generate a root login event and confirm alert fires
# (In a test account — never in production)
aws sts get-caller-identity --profile root-test

# 5. Run Prowler logging checks
prowler aws -g logging
```

---

## Hardening Checklist

- [ ] CloudTrail enabled — multi-region, all management events, log file validation
- [ ] CloudTrail logs sent to S3 with MFA delete and Object Lock enabled
- [ ] GuardDuty enabled in all regions and all accounts
- [ ] AWS Security Hub enabled with CIS, PCI-DSS, AWS Foundational standards
- [ ] VPC Flow Logs enabled on all VPCs
- [ ] Log retention ≥ 90 days hot, 1 year cold storage (per compliance requirements)
- [ ] CloudWatch alarms for: root login, IAM changes, MFA disable, CloudTrail disable, S3 policy changes
- [ ] Azure Defender for Cloud enabled on all resource types
- [ ] GCP data access audit logs enabled for all services
- [ ] SIEM configured with automatic triage for CRITICAL alerts
- [ ] Alerts tested quarterly — confirm they fire correctly
- [ ] Logging cannot be disabled without MFA or secondary approval

---

## Real-World CVEs & Incidents

| Incident | Year | Summary |
|---|---|---|
| SolarWinds (Orion) | 2020 | Attackers were inside victim networks for 9+ months undetected — insufficient logging and no behavioral analysis |
| Uber breach | 2022 | Attacker had access for hours before detection — no UEBA or anomaly detection on admin credential usage |
| LastPass breach | 2022 | DevOps engineer's home computer targeted — attacker persisted 2+ months before detection |
| Okta breach | 2022 | Third-party support vendor breached — Okta had logs but delayed analysis — 2-month gap in detection |
| Microsoft Exchange Online | 2023 | Chinese threat actor accessed email for 30 days before detection — logs only available to premium customers |

---

## References

- [AWS CloudTrail best practices](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html)
- [AWS GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [AWS Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub.html)
- [Azure Defender for Cloud](https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-cloud-introduction)
- [GCP Cloud Audit Logs](https://cloud.google.com/logging/docs/audit)
- [Kubernetes Audit Logging](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [MITRE T1562 — Impair Defenses](https://attack.mitre.org/techniques/T1562/)

---

*Part of the [cloud-security-problems](../) series — practical write-ups on real-world security issues companies face in cloud environments.*
