# 10-Common-Cloud-Security-Issues
Cloud security issues include misconfigurations, excessive IAM permissions, insecure APIs, and poor visibility, which can expose data and workloads. Mitigation requires least privilege access, encryption, and continuous monitoring across cloud environments.

# ☁️ Cloud Security Problems — Practical Write-ups

> Real-world cloud security issues, how they happen, how to detect them, and how to fix them.
> Each write-up follows a consistent format: overview → detection → fix → hardening checklist → real-world incidents.

## 🗂️ Issues

| # | Issue | Severity | Category |
|---|-------|----------|----------|
| 01 | [Misconfigured Cloud Storage (S3, Blob, Buckets)](./01-misconfigured-cloud-storage/README.md) | 🔴 Critical | Configuration |
| 02 | [Weak IAM Policies / Over-Permissioned Access](./02-weak-iam-policies/README.md) | 🔴 Critical | Identity & Access |
| 03 | [Exposed Secrets (API Keys, Tokens, Credentials)](./03-exposed-secrets/README.md) | 🔴 Critical | Secrets Management |
| 04 | [Unsecured APIs](./04-unsecured-apis/README.md) | 🔴 Critical | API Security |
| 05 | [Poor Network Security (Open Ports, Bad Security Groups)](./05-poor-network-security/README.md) | 🔴 Critical | Network |
| 06 | [Insecure Containers & Vulnerable Images](./06-insecure-containers/README.md) | 🟠 High | Container Security |
| 07 | [Lack of Logging and Monitoring](./07-lack-of-logging-monitoring/README.md) | 🟠 High | Observability |
| 08 | [Unpatched Systems / Known Vulnerabilities](./08-unpatched-systems/README.md) | 🟠 High | Patch Management |
| 09 | [No Encryption (Data at Rest & In Transit)](./09-no-encryption/README.md) | 🟠 High | Cryptography |
| 10 | [Account Hijacking (Phishing, Credential Theft)](./10-account-hijacking/README.md) | 🔴 Critical | Identity & Access |

## 🧭 How to Use This Repo

Each issue directory contains a `README.md` with:

- **Overview** — what the problem is and why it matters
- **Why It Happens** — root causes and common patterns
- **What Can Go Wrong** — real impact scenarios
- **How to Detect It** — CLI commands, tools, scanning techniques
- **The Fix** — concrete remediation steps with code/config examples
- **Verification** — how to confirm the fix worked
- **Hardening Checklist** — copy-paste checklist for your team
- **Real-World CVEs & Incidents** — actual breaches caused by this issue
- **References** — official docs and further reading

## 🛠️ Tools Referenced

| Tool | Purpose |
|------|---------|
| [ScoutSuite](https://github.com/nccgroup/ScoutSuite) | Multi-cloud security auditing |
| [Prowler](https://github.com/prowler-cloud/prowler) | AWS/Azure/GCP security assessment |
| [Trivy](https://github.com/aquasecurity/trivy) | Container & config vulnerability scanning |
| [truffleHog](https://github.com/trufflesecurity/trufflehog) | Secrets scanning in repos and history |
| [Checkov](https://github.com/bridgecrewio/checkov) | IaC static analysis (Terraform, CloudFormation) |
| [CloudSploit](https://github.com/aquasecurity/cloudsploit) | Cloud infrastructure security scanning |
| [Steampipe](https://steampipe.io/) | SQL-based cloud security queries |

## 📌 MITRE ATT&CK Coverage

| Technique | Issues Covered |
|-----------|---------------|
| T1530 — Data from Cloud Storage | #01 |
| T1078 — Valid Accounts | #02, #10 |
| T1552 — Unsecured Credentials | #03 |
| T1190 — Exploit Public-Facing Application | #04 |
| T1133 — External Remote Services | #05 |
| T1610 — Deploy Container | #06 |
| T1562 — Impair Defenses | #07 |
| T1203 — Exploitation for Client Execution | #08 |
| T1040 — Network Sniffing | #09 |
| T1586 — Compromise Accounts | #10 |

*Practical write-ups on real-world security issues companies face in cloud environments.*
