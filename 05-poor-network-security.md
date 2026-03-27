# ☁️ Cloud Security Problem #5 — Poor Network Security (Open Ports, Bad Security Groups)

> **Severity:** 🔴 Critical  
> **Category:** Network Security  
> **MITRE ATT&CK:** [T1133 – External Remote Services](https://attack.mitre.org/techniques/T1133/)  
> **CWE:** [CWE-923 – Improper Restriction of Communication Channel to Intended Endpoints](https://cwe.mitre.org/data/definitions/923.html)

---

## Table of Contents

- [Overview](#overview)
- [Why It Happens](#why-it-happens)
- [What Can Go Wrong](#what-can-go-wrong)
- [How to Detect It](#how-to-detect-it)
- [The Fix](#the-fix)
  - [Option 1: Lock Down AWS Security Groups](#option-1-lock-down-aws-security-groups)
  - [Option 2: Azure NSG Rules](#option-2-azure-nsg-rules)
  - [Option 3: GCP Firewall Rules](#option-3-gcp-firewall-rules)
  - [Option 4: Network Segmentation with VPCs](#option-4-network-segmentation-with-vpcs)
  - [Option 5: Enforce via IaC (Terraform)](#option-5-enforce-via-iac-terraform)
- [Verification](#verification)
- [Hardening Checklist](#hardening-checklist)
- [Real-World CVEs & Incidents](#real-world-cves--incidents)
- [References](#references)

---

## Overview

Misconfigured security groups, open firewall rules, and flat network architectures give attackers direct access to databases, caches, internal services, and management interfaces that should never be internet-facing. A single security group rule with `0.0.0.0/0` on port 22 (SSH) or 3306 (MySQL) can expose critical infrastructure to the entire internet.

Cloud firewalls are permissive by default in many configurations — teams must actively enforce least-privilege networking.

---

## Why It Happens

- Security groups opened to `0.0.0.0/0` for debugging and never tightened
- "Allow All" rules used during development and promoted to production
- Teams unaware of what ports services actually bind to
- No network segmentation — all resources in a single flat VPC subnet
- Jump boxes and bastion hosts bypassed for convenience
- Default VPC used with permissive default security group

```hcl
# Alarmingly common Terraform — SSH and DB open to the internet
resource "aws_security_group_rule" "ssh_open" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]  # ← entire internet
}

resource "aws_security_group_rule" "mysql_open" {
  type        = "from_port" = 3306
  cidr_blocks = ["0.0.0.0/0"]  # ← database exposed to internet
}
```

---

## What Can Go Wrong

| Scenario | Impact |
|---|---|
| SSH open to internet | Brute force, credential stuffing, ransomware deployment |
| RDP (3389) open to internet | Ransomware entry point — most ransomware enters via RDP |
| MySQL/Postgres exposed | Direct database access, data exfiltration |
| Redis/Memcached exposed | No-auth-by-default services give full data access |
| Kubernetes NodePort exposed | Direct access to cluster workloads |
| Elasticsearch open to internet | Entire index readable and deletable with no auth |

---

## How to Detect It

### AWS — Find dangerous security group rules

```bash
# Find security groups with SSH open to the world
aws ec2 describe-security-groups \
  --filters Name=ip-permission.from-port,Values=22 \
             Name=ip-permission.cidr,Values='0.0.0.0/0' \
  --query "SecurityGroups[*].{ID:GroupId,Name:GroupName}"

# Find security groups with RDP open to the world
aws ec2 describe-security-groups \
  --filters Name=ip-permission.from-port,Values=3389 \
             Name=ip-permission.cidr,Values='0.0.0.0/0' \
  --query "SecurityGroups[*].{ID:GroupId,Name:GroupName}"

# Find all rules open to 0.0.0.0/0
aws ec2 describe-security-groups \
  --query "SecurityGroups[?IpPermissions[?IpRanges[?CidrIp=='0.0.0.0/0']]].{Name:GroupName,ID:GroupId}"
```

### Use Prowler

```bash
prowler aws --check ec2_securitygroup_allow_ingress_from_internet_to_port_22 \
               ec2_securitygroup_allow_ingress_from_internet_to_port_3389 \
               ec2_securitygroup_allow_ingress_from_internet_to_any_port
```

### Azure — Check NSG rules

```bash
# List all NSGs and inbound rules
az network nsg list --query "[].{Name:name,RG:resourceGroup}" -o table

# Find rules allowing any source
az network nsg rule list \
  --nsg-name <nsg-name> \
  --resource-group <rg> \
  --query "[?sourceAddressPrefix=='*' || sourceAddressPrefix=='Internet'].{Name:name,Port:destinationPortRange,Source:sourceAddressPrefix}" \
  -o table
```

### GCP — Check firewall rules

```bash
# List all firewall rules allowing ingress from any IP
gcloud compute firewall-rules list \
  --filter="direction=INGRESS AND sourceRanges='0.0.0.0/0'" \
  --format="table(name, network, allowed, targetTags)"

# Find rules allowing SSH or RDP from internet
gcloud compute firewall-rules list \
  --filter="direction=INGRESS AND (allowed.ports=22 OR allowed.ports=3389) AND sourceRanges='0.0.0.0/0'"
```

### Scan open ports from outside

```bash
# External perspective — scan your own IP ranges
nmap -sV --open -p 22,23,3306,5432,6379,9200,27017,2375,6443 <your-ip-range>

# Masscan for fast broad port scan
masscan <your-cidr> -p 0-65535 --rate 10000
```

---

## The Fix

### Option 1: Lock Down AWS Security Groups

```bash
# Remove dangerous inbound rules
# Remove SSH open to internet
aws ec2 revoke-security-group-ingress \
  --group-id sg-xxxxxxxxx \
  --protocol tcp \
  --port 22 \
  --cidr 0.0.0.0/0

# Add SSH restricted to VPN/bastion IP only
aws ec2 authorize-security-group-ingress \
  --group-id sg-xxxxxxxxx \
  --protocol tcp \
  --port 22 \
  --cidr 10.0.0.0/8  # internal VPN range only
```

**Proper security group structure:**

```hcl
# ✅ Web tier — only 80/443 from internet
resource "aws_security_group" "web" {
  name   = "web-tier"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ✅ App tier — only from web tier security group
resource "aws_security_group" "app" {
  name   = "app-tier"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.web.id]  # only from web tier
  }
}

# ✅ DB tier — only from app tier security group
resource "aws_security_group" "db" {
  name   = "db-tier"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]  # only from app tier
  }
}
```

### Option 2: Azure NSG Rules

```bash
# Deny all inbound, allow only specific ports from specific sources
az network nsg rule create \
  --resource-group <rg> \
  --nsg-name <nsg-name> \
  --name DenyAllInbound \
  --priority 4096 \
  --direction Inbound \
  --access Deny \
  --protocol '*' \
  --source-address-prefix '*' \
  --destination-port-range '*'

# Allow HTTPS from internet only
az network nsg rule create \
  --resource-group <rg> \
  --nsg-name <nsg-name> \
  --name AllowHTTPS \
  --priority 100 \
  --direction Inbound \
  --access Allow \
  --protocol Tcp \
  --source-address-prefix Internet \
  --destination-port-range 443
```

### Option 3: GCP Firewall Rules

```bash
# Delete overly permissive rule
gcloud compute firewall-rules delete allow-ssh-from-internet

# Create restricted SSH rule — only from IAP (Identity-Aware Proxy)
gcloud compute firewall-rules create allow-ssh-iap \
  --allow tcp:22 \
  --source-ranges 35.235.240.0/20 \  # Google IAP IP range
  --target-tags ssh-allowed \
  --description "Allow SSH only via IAP"

# Use IAP for SSH instead of opening port to internet
gcloud compute ssh <instance-name> --tunnel-through-iap
```

### Option 4: Network Segmentation with VPCs

```hcl
# ✅ Three-tier VPC architecture (AWS)
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 5.0"

  name = "production"
  cidr = "10.0.0.0/16"

  azs              = ["us-east-1a", "us-east-1b", "us-east-1c"]
  public_subnets   = ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]
  private_subnets  = ["10.0.11.0/24", "10.0.12.0/24", "10.0.13.0/24"]
  database_subnets = ["10.0.21.0/24", "10.0.22.0/24", "10.0.23.0/24"]

  enable_nat_gateway = true
  single_nat_gateway = false  # HA

  # Database subnet has no route to internet
  create_database_internet_gateway_route = false
  create_database_nat_gateway_route      = false
}
```

### Option 5: Enforce via IaC (Terraform)

```bash
# Run Checkov to detect open security group rules
checkov -d . --check CKV_AWS_24,CKV_AWS_25,CKV_AWS_87

# Outputs:
# FAILED: CKV_AWS_24: "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22"
# FAILED: CKV_AWS_25: "Ensure no security groups allow ingress from 0.0.0.0:0 to port 3389"
```

---

## Verification

```bash
# 1. Confirm SSH not reachable from internet
nc -zv <public-ip> 22
# Expected: Connection refused or timeout (not "Connected")

# 2. Confirm DB not reachable from internet
nc -zv <public-ip> 5432
# Expected: Connection refused

# 3. Run Prowler network checks
prowler aws -g networking

# 4. Verify security group has no 0.0.0.0/0 on sensitive ports
aws ec2 describe-security-groups --group-ids sg-xxxxxxxxx \
  --query "SecurityGroups[].IpPermissions[?IpRanges[?CidrIp=='0.0.0.0/0']]"
# Expected: empty array []
```

---

## Hardening Checklist

- [ ] No security groups allow inbound SSH (22) or RDP (3389) from `0.0.0.0/0`
- [ ] No security groups allow inbound database ports (3306, 5432, 27017, 6379) from `0.0.0.0/0`
- [ ] Web tier only exposes 80/443 to internet
- [ ] App and DB tiers use security group references, not CIDR ranges
- [ ] Bastion host or VPN used for admin access — not direct SSH
- [ ] AWS Systems Manager Session Manager used instead of SSH where possible
- [ ] Default VPC not used in production
- [ ] VPC Flow Logs enabled for network visibility
- [ ] AWS Config rules: `restricted-ssh`, `restricted-common-ports` enabled
- [ ] Checkov/Prowler network checks in CI pipeline
- [ ] GCP: IAP used for SSH instead of open port 22
- [ ] Azure: JIT (Just-in-Time) VM access enabled for management ports

---

## Real-World CVEs & Incidents

| Incident | Year | Summary |
|---|---|---|
| MongoDB ransomware wave | 2017 | 27,000+ MongoDB instances with no auth exposed on port 27017 — wiped and held for ransom |
| Redis ransomware | 2018+ | Thousands of Redis instances exposed on port 6379 — data deleted, ransomware dropped |
| Elasticsearch mass exposure | 2019 | 1B+ records across hundreds of companies leaked via open Elasticsearch on port 9200 |
| Florida water treatment hack | 2021 | TeamViewer exposed to internet on operational technology network — attacker raised sodium hydroxide levels |
| Microsoft Exchange ProxyLogon | 2021 | Chained SSRF + ACL bypass on Exchange servers — 250,000+ servers worldwide compromised |

---

## References

- [AWS Security Group best practices](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)
- [AWS Systems Manager Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html)
- [Azure NSG best practices](https://learn.microsoft.com/en-us/azure/security/fundamentals/network-best-practices)
- [GCP Identity-Aware Proxy for SSH](https://cloud.google.com/iap/docs/using-tcp-forwarding)
- [VPC Flow Logs](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html)
- [MITRE T1133 — External Remote Services](https://attack.mitre.org/techniques/T1133/)

---

*Part of the [cloud-security-problems](../) series — practical write-ups on real-world security issues companies face in cloud environments.*
