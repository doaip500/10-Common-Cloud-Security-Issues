# ☁️ Cloud Security Problem #4 — Unsecured APIs

> **Severity:** 🔴 Critical  
> **Category:** API Security  
> **MITRE ATT&CK:** [T1190 – Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)  
> **CWE:** [CWE-306 – Missing Authentication for Critical Function](https://cwe.mitre.org/data/definitions/306.html)

---

## Table of Contents

- [Overview](#overview)
- [Why It Happens](#why-it-happens)
- [What Can Go Wrong](#what-can-go-wrong)
- [How to Detect It](#how-to-detect-it)
- [The Fix](#the-fix)
  - [Option 1: Authentication & Authorization](#option-1-authentication--authorization)
  - [Option 2: API Gateway with Rate Limiting & WAF](#option-2-api-gateway-with-rate-limiting--waf)
  - [Option 3: mTLS for Internal APIs](#option-3-mtls-for-internal-apis)
  - [Option 4: Input Validation & Schema Enforcement](#option-4-input-validation--schema-enforcement)
- [Verification](#verification)
- [Hardening Checklist](#hardening-checklist)
- [Real-World CVEs & Incidents](#real-world-cves--incidents)
- [References](#references)

---

## Overview

Unsecured APIs are a leading attack vector in cloud environments. This includes APIs with no authentication, broken object-level authorization (BOLA/IDOR), missing rate limiting, excessive data exposure, and unauthenticated management endpoints. Cloud-native applications often expose dozens of microservice APIs, expanding the attack surface significantly.

The OWASP API Security Top 10 documents these as the most critical class of vulnerabilities affecting modern applications.

---

## Why It Happens

- APIs deployed for internal use accidentally exposed to the internet via misconfigured load balancers or security groups
- Authentication added to frontend but forgotten on direct API endpoints
- Admin/debug endpoints left enabled in production
- Rate limiting omitted because "it's behind a login"
- Object-level authorization skipped — user ID taken from request body, not verified against session
- Cloud management APIs (Kubernetes API server, Docker daemon) left publicly accessible

```python
# Broken Object Level Authorization — extremely common
@app.get("/api/v1/invoices/{invoice_id}")
def get_invoice(invoice_id: int):
    # ❌ No check that the logged-in user owns this invoice
    return db.query(Invoice).filter(Invoice.id == invoice_id).first()
```

---

## What Can Go Wrong

| Scenario | Impact |
|---|---|
| Unauthenticated admin API | Full application takeover, data deletion |
| BOLA/IDOR vulnerability | Access any user's data by incrementing an ID |
| No rate limiting | Credential stuffing, brute force, account enumeration |
| Exposed Kubernetes API server | Cluster takeover, pod deployment, secret extraction |
| Verbose error messages | Internal stack traces reveal architecture, dependencies |
| Unauthenticated metadata API | Cloud credentials extracted via SSRF |

---

## How to Detect It

### Find exposed API endpoints

```bash
# Scan for open API ports (common ports)
nmap -sV -p 80,443,8080,8443,3000,5000,8000,9000 <target-ip>

# Check if Kubernetes API server is publicly accessible
curl -k https://<cluster-ip>:6443/api/v1/namespaces
# Should return 401 Unauthorized, NOT a list of namespaces

# Check for exposed Docker API
curl http://<host>:2375/containers/json
# Should fail — never be publicly accessible
```

### Test for missing authentication

```bash
# Test API without auth token — should return 401
curl -s -o /dev/null -w "%{http_code}" \
  https://api.example.com/v1/users

# Test for BOLA — access another user's resource
curl -H "Authorization: Bearer <your-token>" \
  https://api.example.com/v1/invoices/1
curl -H "Authorization: Bearer <your-token>" \
  https://api.example.com/v1/invoices/2  # Should fail if not your invoice
```

### Scan with OWASP ZAP

```bash
# Run OWASP ZAP API scan
docker run -t owasp/zap2docker-stable zap-api-scan.py \
  -t https://api.example.com/openapi.json \
  -f openapi \
  -r zap-report.html
```

### Check AWS API Gateway settings

```bash
# List APIs and check auth type
aws apigateway get-rest-apis
aws apigateway get-resources --rest-api-id <api-id>

# Check if usage plan / API key is required
aws apigateway get-usage-plans

# Check WAF association
aws wafv2 list-web-acls --scope REGIONAL
```

---

## The Fix

### Option 1: Authentication & Authorization

**JWT authentication middleware (FastAPI example):**

```python
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

async def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
    return get_user(user_id)

# ✅ Fix BOLA — always verify ownership
@app.get("/api/v1/invoices/{invoice_id}")
async def get_invoice(
    invoice_id: int,
    current_user: User = Depends(get_current_user)
):
    invoice = db.query(Invoice).filter(
        Invoice.id == invoice_id,
        Invoice.user_id == current_user.id  # ← ownership check
    ).first()
    if not invoice:
        raise HTTPException(status_code=404, detail="Not found")
    return invoice
```

### Option 2: API Gateway with Rate Limiting & WAF

**AWS API Gateway with WAF:**

```hcl
# Terraform — API Gateway with usage plan and WAF
resource "aws_api_gateway_usage_plan" "main" {
  name = "standard"

  throttle_settings {
    burst_limit = 100
    rate_limit  = 50  # requests per second
  }

  quota_settings {
    limit  = 10000
    period = "DAY"
  }
}

resource "aws_wafv2_web_acl" "api" {
  name  = "api-waf"
  scope = "REGIONAL"

  default_action { allow {} }

  rule {
    name     = "RateLimitRule"
    priority = 1
    action { block {} }
    statement {
      rate_based_statement {
        limit              = 1000
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "RateLimitRule"
      sampled_requests_enabled   = true
    }
  }
}
```

**Rate limiting in nginx:**

```nginx
# nginx.conf
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;

  server {
    location /api/ {
      limit_req zone=api burst=20 nodelay;
      limit_req_status 429;
      proxy_pass http://backend;
    }
  }
}
```

### Option 3: mTLS for Internal APIs

```yaml
# Kubernetes — enforce mTLS between services with Istio
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: production
spec:
  mtls:
    mode: STRICT  # All inter-service communication must use mTLS
```

```bash
# Generate mTLS certs for internal services
# Using cert-manager in Kubernetes
kubectl apply -f - <<EOF
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-service-cert
spec:
  secretName: api-service-tls
  issuerRef:
    name: internal-ca
    kind: ClusterIssuer
  dnsNames:
    - api-service.production.svc.cluster.local
EOF
```

### Option 4: Input Validation & Schema Enforcement

```python
from pydantic import BaseModel, validator, constr
from typing import Optional

class CreateOrderRequest(BaseModel):
    # ✅ Strict typing, max lengths, no arbitrary fields
    product_id: int
    quantity: int
    note: Optional[constr(max_length=500)] = None

    @validator("quantity")
    def quantity_must_be_positive(cls, v):
        if v <= 0 or v > 1000:
            raise ValueError("Quantity must be between 1 and 1000")
        return v

# Never expose internal errors
@app.exception_handler(Exception)
async def generic_exception_handler(request, exc):
    # Log full error internally, return generic message to client
    logger.error(f"Unhandled error: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"}  # No stack trace
    )
```

---

## Verification

```bash
# 1. Confirm all endpoints require auth
curl -s -o /dev/null -w "%{http_code}" https://api.example.com/v1/users
# Expected: 401

# 2. Test rate limiting
for i in $(seq 1 200); do
  curl -s -o /dev/null -w "%{http_code}\n" https://api.example.com/v1/ping
done | sort | uniq -c
# Expected: 429 responses after threshold

# 3. Check Kubernetes API server access
curl -k https://<cluster-endpoint>:6443/api/v1/pods
# Expected: 401 Unauthorized

# 4. Run OWASP ZAP scan and review report
docker run -t owasp/zap2docker-stable zap-api-scan.py \
  -t https://api.example.com/openapi.json -f openapi
```

---

## Hardening Checklist

- [ ] All API endpoints require authentication (no unauthenticated GET routes for sensitive data)
- [ ] Object-level authorization enforced — ownership checked server-side, not trusted from request
- [ ] Rate limiting applied at API Gateway or application level
- [ ] WAF deployed in front of public-facing APIs
- [ ] Kubernetes API server not publicly accessible
- [ ] Docker daemon port (2375/2376) not exposed
- [ ] Verbose error messages disabled in production — no stack traces in responses
- [ ] Input validation with strict schema on all endpoints
- [ ] API versioning in place — old versions deprecated and removed
- [ ] OWASP ZAP or Burp Suite scans run before each release
- [ ] mTLS enforced for internal service-to-service communication
- [ ] API access logs enabled and monitored for anomalies

---

## Real-World CVEs & Incidents

| Incident / CVE | Year | Summary |
|---|---|---|
| Peloton API exposure | 2021 | Unauthenticated API returned any user's private workout data without a token |
| Experian API BOLA | 2021 | API returned credit scores for any Social Security Number without verification |
| Optus breach | 2022 | Unauthenticated API exposed personally identifiable data for 9.8M Australians |
| T-Mobile API abuse | 2023 | BOLA in API allowed attacker to access 37M customer account records |
| Nissan source code leak | 2022 | Nissan North America Git server publicly exposed with default credentials |

---

## References

- [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)
- [OWASP ZAP — API scanning](https://www.zaproxy.org/docs/docker/api-scan/)
- [AWS API Gateway throttling](https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-request-throttling.html)
- [Istio mTLS](https://istio.io/latest/docs/concepts/security/#mutual-tls-authentication)
- [MITRE T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)

---

*Part of the [cloud-security-problems](../) series — practical write-ups on real-world security issues companies face in cloud environments.*
