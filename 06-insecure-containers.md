# ☁️ Cloud Security Problem #6 — Insecure Containers & Vulnerable Images

> **Severity:** 🟠 High  
> **Category:** Container Security  
> **MITRE ATT&CK:** [T1610 – Deploy Container](https://attack.mitre.org/techniques/T1610/)  
> **CWE:** [CWE-1188 – Insecure Default Initialization of Resource](https://cwe.mitre.org/data/definitions/1188.html)

---

## Table of Contents

- [Overview](#overview)
- [Why It Happens](#why-it-happens)
- [What Can Go Wrong](#what-can-go-wrong)
- [How to Detect It](#how-to-detect-it)
- [The Fix](#the-fix)
  - [Option 1: Use Minimal Base Images](#option-1-use-minimal-base-images)
  - [Option 2: Run as Non-Root](#option-2-run-as-non-root)
  - [Option 3: Scan Images in CI Pipeline](#option-3-scan-images-in-ci-pipeline)
  - [Option 4: Kubernetes Security Context](#option-4-kubernetes-security-context)
  - [Option 5: Admission Control with OPA/Gatekeeper](#option-5-admission-control-with-opagatekeeper)
- [Verification](#verification)
- [Hardening Checklist](#hardening-checklist)
- [Real-World CVEs & Incidents](#real-world-cves--incidents)
- [References](#references)

---

## Overview

Container images pulled from public registries, built on outdated base images, or running as root introduce known CVEs and configuration weaknesses directly into your cloud workloads. Kubernetes clusters running privileged containers or with permissive pod security settings amplify the blast radius significantly — a compromised container can become a foothold for full cluster or host takeover.

---

## Why It Happens

- Teams use `FROM ubuntu:latest` or `FROM node:latest` — hundreds of packages, many vulnerable
- Images built once and never rebuilt as base images receive security patches
- Containers run as root because it's the default and "it just works"
- Privileged containers used for convenience when specific capabilities are needed
- Images pulled from Docker Hub without signature verification
- No vulnerability scanning in CI pipeline — issues only discovered in production

```dockerfile
# Dangerously common Dockerfile
FROM ubuntu:latest           # hundreds of packages, many with CVEs
RUN apt-get install -y curl nodejs npm
COPY . /app
CMD ["node", "/app/server.js"]
# Runs as root by default
```

---

## What Can Go Wrong

| Scenario | Impact |
|---|---|
| Image with known CVE | Attacker exploits unpatched vulnerability to gain code execution |
| Container running as root | Container escape = root on host |
| Privileged container | Full host access — identical to running directly on host |
| Malicious image from Docker Hub | Supply chain attack — backdoor executed in your cluster |
| Writable root filesystem | Attacker modifies container files, persists malware |
| Host path mounts | Container accesses host filesystem, steals credentials |

---

## How to Detect It

### Scan images with Trivy

```bash
# Scan a local or remote image
trivy image myapp:latest

# Scan with severity filter
trivy image --severity HIGH,CRITICAL myapp:latest

# Scan in CI — exit code 1 if CRITICAL found
trivy image --exit-code 1 --severity CRITICAL myapp:latest

# Scan a Dockerfile for misconfigurations
trivy config ./Dockerfile
```

### Scan with Grype

```bash
# Install grype
brew install anchore/grype/grype

# Scan image
grype myapp:latest

# Scan with SBOM output
grype myapp:latest -o cyclonedx > sbom.xml
```

### Check for root-running containers

```bash
# Find containers running as root in Kubernetes
kubectl get pods -A -o json | \
  jq -r '.items[] | select(.spec.containers[].securityContext.runAsUser == 0 or .spec.containers[].securityContext == null) | "\(.metadata.namespace)/\(.metadata.name)"'

# Check specific pod security context
kubectl describe pod <pod-name> | grep -A10 "Security Context"

# Find privileged containers
kubectl get pods -A -o json | \
  jq -r '.items[] | select(.spec.containers[].securityContext.privileged == true) | "\(.metadata.namespace)/\(.metadata.name)"'
```

### Audit with kube-bench

```bash
# CIS Kubernetes benchmark
docker run --rm --pid=host \
  -v /etc:/etc:ro \
  -v /var:/var:ro \
  -v /usr/lib/systemd:/usr/lib/systemd:ro \
  aquasec/kube-bench:latest run --targets node
```

---

## The Fix

### Option 1: Use Minimal Base Images

```dockerfile
# ❌ Before — bloated base image
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y python3 python3-pip
COPY requirements.txt .
RUN pip3 install -r requirements.txt
COPY . /app
CMD ["python3", "/app/main.py"]

# ✅ After — minimal distroless image
FROM python:3.12-slim AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

FROM gcr.io/distroless/python3-debian12
COPY --from=builder /root/.local /root/.local
COPY --from=builder /app /app
WORKDIR /app
CMD ["main.py"]
```

**Use multi-stage builds to minimize attack surface:**

```dockerfile
# ✅ Multi-stage — build tools not in final image
FROM golang:1.22 AS builder
WORKDIR /app
COPY go.* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /app/server .

# Final image — just the binary, nothing else
FROM scratch
COPY --from=builder /app/server /server
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
ENTRYPOINT ["/server"]
```

### Option 2: Run as Non-Root

```dockerfile
# ✅ Create and use a non-root user
FROM node:20-alpine

WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production

# Create non-root user
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

COPY --chown=appuser:appgroup . .

# Switch to non-root before CMD
USER appuser

EXPOSE 3000
CMD ["node", "server.js"]
```

### Option 3: Scan Images in CI Pipeline

**GitHub Actions:**

```yaml
name: Container Security Scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build image
        run: docker build -t myapp:${{ github.sha }} .

      - name: Trivy scan
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: myapp:${{ github.sha }}
          format: sarif
          output: trivy-results.sarif
          severity: HIGH,CRITICAL
          exit-code: 1  # fail pipeline on critical CVEs

      - name: Upload SARIF to GitHub Security tab
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: trivy-results.sarif
```

**Pin image digests, not just tags:**

```dockerfile
# ❌ Tag can be overwritten (supply chain attack)
FROM node:20-alpine

# ✅ Digest is immutable
FROM node:20-alpine@sha256:a0b1c2d3e4f5...
```

### Option 4: Kubernetes Security Context

```yaml
# ✅ Secure pod spec
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile:
      type: RuntimeDefault

  containers:
    - name: app
      image: myapp:latest
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]   # drop all Linux capabilities
          add: []         # add only what's strictly needed
        privileged: false

      volumeMounts:
        - mountPath: /tmp    # writable scratch space only
          name: tmp-dir

  volumes:
    - name: tmp-dir
      emptyDir: {}
```

### Option 5: Admission Control with OPA/Gatekeeper

```yaml
# Block privileged containers cluster-wide
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPPrivilegedContainer
metadata:
  name: no-privileged-containers
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
    excludedNamespaces: ["kube-system"]
---
# Require non-root user
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPAllowedUsers
metadata:
  name: require-non-root
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
  parameters:
    runAsUser:
      rule: MustRunAsNonRoot
```

---

## Verification

```bash
# 1. Confirm no critical CVEs in image
trivy image --severity CRITICAL --exit-code 1 myapp:latest
# Expected: exit code 0

# 2. Confirm container does not run as root
docker run --rm myapp:latest id
# Expected: uid=1000(appuser) gid=1000(appgroup) — NOT uid=0(root)

# 3. Confirm read-only filesystem
docker run --rm myapp:latest touch /test-write
# Expected: "Read-only file system" error

# 4. Check Kubernetes pods for non-root
kubectl get pods -o json | jq '.items[].spec.containers[].securityContext'

# 5. Kube-bench CIS scan
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
kubectl logs -l app=kube-bench
```

---

## Hardening Checklist

- [ ] All images scanned with Trivy or Grype in CI pipeline
- [ ] Pipeline fails on HIGH or CRITICAL CVEs (not just reports)
- [ ] Base images pinned to specific digest, not floating tag
- [ ] Minimal base images used (distroless, alpine, scratch where possible)
- [ ] All containers run as non-root user (UID ≥ 1000)
- [ ] `allowPrivilegeEscalation: false` set on all containers
- [ ] `readOnlyRootFilesystem: true` set — only named volumes writable
- [ ] `capabilities: drop: ["ALL"]` applied — add back only what's needed
- [ ] No `privileged: true` containers in production
- [ ] No `hostPID`, `hostNetwork`, `hostIPC` enabled without explicit review
- [ ] OPA Gatekeeper or Kyverno admission policies enforced
- [ ] Image pull policy set to verify signatures (Cosign / Notary)
- [ ] Private container registry used — not unauthenticated Docker Hub

---

## Real-World CVEs & Incidents

| Incident / CVE | Year | Summary |
|---|---|---|
| CVE-2019-5736 runc | 2019 | Vulnerability in runc allowed container escape to host root — affected Docker, Kubernetes, containerd |
| Azurescape | 2021 | Cross-account container escape in Azure Container Instances via privileged container breakout |
| CVE-2022-0185 | 2022 | Linux kernel filesystem context vulnerability — allowed container escape when `CAP_SYS_ADMIN` present |
| Docker Hub malicious images | 2020 | Cryptomining images downloaded millions of times via typosquatting popular image names |
| Siloscape | 2021 | First malware targeting Windows containers in Kubernetes — escaped via Windows Server Container |

---

## References

- [Trivy — container vulnerability scanner](https://github.com/aquasecurity/trivy)
- [Google Distroless images](https://github.com/GoogleContainerTools/distroless)
- [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [OPA Gatekeeper](https://open-policy-agent.github.io/gatekeeper/)
- [kube-bench — CIS benchmark](https://github.com/aquasecurity/kube-bench)
- [Cosign — container image signing](https://github.com/sigstore/cosign)
- [MITRE T1610 — Deploy Container](https://attack.mitre.org/techniques/T1610/)

---

*Part of the [cloud-security-problems](../) series — practical write-ups on real-world security issues companies face in cloud environments.*
