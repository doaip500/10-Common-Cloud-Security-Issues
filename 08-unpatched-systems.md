# ☁️ Cloud Security Problem #8 — Unpatched Systems / Known Vulnerabilities

> **Severity:** 🟠 High  
> **Category:** Patch Management  
> **MITRE ATT&CK:** [T1203 – Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203/)  
> **CWE:** [CWE-1104 – Use of Unmaintained Third Party Components](https://cwe.mitre.org/data/definitions/1104.html)

---

## Table of Contents

- [Overview](#overview)
- [Why It Happens](#why-it-happens)
- [What Can Go Wrong](#what-can-go-wrong)
- [How to Detect It](#how-to-detect-it)
- [The Fix](#the-fix)
  - [Option 1: Automated Patch Management (AWS Systems Manager)](#option-1-automated-patch-management-aws-systems-manager)
  - [Option 2: Immutable Infrastructure — Rebuild Don't Patch](#option-2-immutable-infrastructure--rebuild-dont-patch)
  - [Option 3: Dependency Scanning in CI](#option-3-dependency-scanning-in-ci)
  - [Option 4: OS Hardening and Minimal Images](#option-4-os-hardening-and-minimal-images)
- [Verification](#verification)
- [Hardening Checklist](#hardening-checklist)
- [Real-World CVEs & Incidents](#real-world-cves--incidents)
- [References](#references)

---

## Overview

Known vulnerabilities with published CVEs and available patches are still responsible for a significant proportion of cloud breaches. Attackers routinely exploit vulnerabilities within days of public disclosure — while organisations take weeks or months to patch. In cloud environments, unpatched OS packages, outdated container base images, vulnerable third-party libraries, and end-of-life software all create exploitable attack surface.

---

## Why It Happens

- No automated patch management — patching done manually "when there's time"
- Fear of breaking changes — teams avoid updates that might break applications
- Long release cycles — patching requires a full deployment pipeline
- Containers treated as static artifacts — base images never rebuilt
- No visibility into what's running — shadow VMs, orphaned instances
- End-of-life OS versions still running (Ubuntu 18.04, CentOS 7, etc.)
- Third-party dependencies pinned to old versions and never updated

```bash
# Typical state of an unmanaged cloud fleet
cat /etc/os-release
# Ubuntu 18.04.6 LTS  ← end of life April 2023

apt list --upgradable 2>/dev/null | wc -l
# 127 pending updates, including security patches
```

---

## What Can Go Wrong

| Scenario | Impact |
|---|---|
| Unpatched Log4Shell (CVE-2021-44228) | Remote code execution via logging input — full server compromise |
| Unpatched OpenSSL | TLS traffic decrypted, credentials stolen |
| Outdated kernel | Container escape, privilege escalation, host takeover |
| Vulnerable npm/pip/maven dependency | Supply chain attack, RCE in application |
| EOL OS with no vendor patches | Vulnerabilities accumulate with no fix available |
| Unpatched WordPress/CMS plugins | Defacement, data theft, ransomware entry point |

---

## How to Detect It

### Scan EC2 instances with AWS Inspector

```bash
# Enable AWS Inspector v2
aws inspector2 enable --resource-types EC2,ECR

# List critical findings
aws inspector2 list-findings \
  --filter-criteria '{"findingSeverity":[{"comparison":"EQUALS","value":"CRITICAL"}]}' \
  --query "findings[*].{Title:title,Severity:severity,Resource:resources[0].id}"
```

### Check for missing OS patches

```bash
# Debian/Ubuntu
apt list --upgradable 2>/dev/null | grep -i security

# RHEL/CentOS/Amazon Linux
yum check-update --security

# Check specific CVEs
apt-get changelog <package-name> | grep -i CVE

# Check kernel version vs latest
uname -r
apt-cache show linux-image-$(uname -r | cut -d- -f1-2)-generic | grep Version
```

### Scan dependencies with Trivy

```bash
# Scan filesystem for vulnerable packages
trivy fs --severity HIGH,CRITICAL .

# Scan package files
trivy fs --severity HIGH,CRITICAL package.json
trivy fs --severity HIGH,CRITICAL requirements.txt
trivy fs --severity HIGH,CRITICAL pom.xml

# Scan running container
trivy image --severity HIGH,CRITICAL $(docker ps -q | head -1)
```

### Check EOL software

```bash
# Check OS end-of-life status
cat /etc/os-release | grep VERSION_ID
# Then check: https://endoflife.date/ubuntu

# Check node.js version EOL
node --version
# v16 reached EOL September 2023

# Check Python version
python3 --version
# 3.8 reached EOL October 2024
```

---

## The Fix

### Option 1: Automated Patch Management (AWS Systems Manager)

```bash
# Create a patch baseline — auto-approve security patches after 7 days
aws ssm create-patch-baseline \
  --name "AmazonLinux2-Security-Baseline" \
  --operating-system AMAZON_LINUX_2 \
  --approval-rules '{"PatchRules":[{"PatchFilterGroup":{"PatchFilters":[{"Key":"CLASSIFICATION","Values":["Security","Bugfix"]},{"Key":"SEVERITY","Values":["Critical","Important"]}]},"ApproveAfterDays":7}]}' \
  --approved-patches-compliance-level CRITICAL

# Create a maintenance window — patch every Sunday 2AM
aws ssm create-maintenance-window \
  --name "Sunday-Security-Patching" \
  --schedule "cron(0 2 ? * SUN *)" \
  --duration 4 \
  --cutoff 1 \
  --allow-unassociated-targets

# Register all instances
aws ssm register-target-with-maintenance-window \
  --window-id <window-id> \
  --resource-type INSTANCE \
  --targets "Key=tag:Environment,Values=Production"

# Register patch task
aws ssm register-task-with-maintenance-window \
  --window-id <window-id> \
  --task-arn "arn:aws:ssm:::automation-definition/AWS-PatchAsgInstance" \
  --task-type AUTOMATION \
  --max-concurrency "20%" \
  --max-errors "10%"
```

**Run compliance report:**

```bash
# Check patch compliance across fleet
aws ssm list-compliance-summaries \
  --filters "Key=ComplianceType,Values=Patch,Type=EQUAL"
```

### Option 2: Immutable Infrastructure — Rebuild Don't Patch

```yaml
# GitHub Actions — rebuild container images weekly to get latest patches
name: Weekly Base Image Rebuild
on:
  schedule:
    - cron: '0 2 * * 1'  # Every Monday at 2AM

jobs:
  rebuild:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build with no-cache (gets latest base patches)
        run: |
          docker build --no-cache -t myapp:$(date +%Y%m%d) .
          docker tag myapp:$(date +%Y%m%d) myapp:latest

      - name: Scan rebuilt image
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: myapp:latest
          severity: CRITICAL
          exit-code: 1

      - name: Push if scan passes
        run: docker push myapp:latest
```

**Use AMI pipelines for EC2:**

```hcl
# EC2 Image Builder — build hardened AMI monthly
resource "aws_imagebuilder_image_pipeline" "hardened" {
  name                = "hardened-amazon-linux-2"
  image_recipe_arn    = aws_imagebuilder_image_recipe.base.arn
  infrastructure_configuration_arn = aws_imagebuilder_infrastructure_configuration.build.arn

  schedule {
    schedule_expression  = "cron(0 0 1 * ?)"  # first of every month
    pipeline_execution_start_condition = "EXPRESSION_MATCH_ONLY"
  }
}
```

### Option 3: Dependency Scanning in CI

```yaml
# GitHub Actions — OWASP dependency check + Dependabot
name: Dependency Scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: OWASP Dependency Check
        uses: dependency-check/Dependency-Check_Action@main
        with:
          project: myapp
          path: .
          format: HTML
          args: --failOnCVSS 7

      - name: Trivy filesystem scan
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: fs
          scan-ref: .
          severity: HIGH,CRITICAL
          exit-code: 1
```

**.github/dependabot.yml — auto-raise PRs for outdated deps:**

```yaml
version: 2
updates:
  - package-ecosystem: npm
    directory: "/"
    schedule:
      interval: weekly
    open-pull-requests-limit: 20

  - package-ecosystem: pip
    directory: "/"
    schedule:
      interval: weekly

  - package-ecosystem: docker
    directory: "/"
    schedule:
      interval: weekly

  - package-ecosystem: terraform
    directory: "/infrastructure"
    schedule:
      interval: weekly
```

### Option 4: OS Hardening and Minimal Images

```dockerfile
# ✅ Pin exact base image version (update monthly in pipeline)
FROM python:3.12.3-slim-bookworm

# Run upgrades at build time to catch latest security patches
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Pin dependency versions
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# requirements.txt should use == not >=
```

---

## Verification

```bash
# 1. Check AWS Inspector compliance score
aws inspector2 get-member-ec2-deep-inspection-status

# 2. Confirm no critical CVEs on running instances
aws ssm list-compliance-items \
  --filters "Key=ComplianceType,Values=Patch" \
             "Key=STATUS,Values=NON_COMPLIANT" \
  --query "ComplianceItems[?Severity=='CRITICAL']"

# 3. Check Trivy finds no criticals in production image
trivy image --severity CRITICAL --exit-code 1 \
  $(kubectl get deployment myapp -o jsonpath='{.spec.template.spec.containers[0].image}')

# 4. Verify dependency scan passes in CI
# Check GitHub → Actions → last Dependency Scan run
```

---

## Hardening Checklist

- [ ] AWS Inspector / Azure Defender / GCP Security Command Center enabled for vulnerability scanning
- [ ] Automated patching with maintenance windows configured (SSM Patch Manager)
- [ ] Container images rebuilt weekly with `--no-cache` to pull base image updates
- [ ] Dependabot or Renovate enabled — auto PRs for dependency updates
- [ ] CI pipeline fails on HIGH/CRITICAL CVEs in application dependencies
- [ ] No end-of-life OS versions in production fleet
- [ ] No end-of-life runtimes (Python 3.8, Node 16, Java 11 after EOL)
- [ ] Patch compliance dashboard visible to security team
- [ ] SLA defined: CRITICAL CVEs patched within 24h, HIGH within 7 days
- [ ] AMI/image pipeline rebuilds base images monthly
- [ ] Unattended-upgrades enabled on long-lived VMs for security patches
- [ ] EOL tracking spreadsheet / tool in place (endoflife.date API)

---

## Real-World CVEs & Incidents

| Incident / CVE | Year | Summary |
|---|---|---|
| Equifax breach | 2017 | Apache Struts CVE-2017-5638 exploited — patch available 2 months before breach — 147M records exposed |
| Log4Shell (CVE-2021-44228) | 2021 | Log4j RCE — attackers exploited unpatched instances hours after disclosure — affected millions of systems |
| ProxyLogon (CVE-2021-26855) | 2021 | Microsoft Exchange 0-day — 250,000 servers compromised due to slow patching |
| MOVEit (CVE-2023-34362) | 2023 | SQL injection in MOVEit Transfer — Cl0p ransomware group hit 1,000+ organisations before patch applied |
| Citrix Bleed (CVE-2023-4966) | 2023 | Session token leak in Citrix NetScaler — exploited in large-scale ransomware campaigns despite patch availability |

---

## References

- [AWS Systems Manager Patch Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-patch.html)
- [AWS Inspector v2](https://docs.aws.amazon.com/inspector/latest/user/getting_started_tutorial.html)
- [OWASP Dependency Check](https://owasp.org/www-project-dependency-check/)
- [Dependabot](https://docs.github.com/en/code-security/dependabot)
- [endoflife.date — track EOL software](https://endoflife.date/)
- [Trivy — vulnerability scanner](https://github.com/aquasecurity/trivy)
- [MITRE T1203 — Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203/)

---

*Part of the [cloud-security-problems](../) series — practical write-ups on real-world security issues companies face in cloud environments.*
