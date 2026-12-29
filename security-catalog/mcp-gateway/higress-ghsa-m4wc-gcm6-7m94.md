---
id: GHSA-m4wc-gcm6-7m94, CVE-2026-151060
project: Higress
category: mcp-gateway
published: 2026-11-06
severity: high
cvss: unknown
affected: ">= 2.0.0, <= 2.2.4"
fixed: "2.2.5"
class: identity header spoofing
relevance: high
summary: "A consumer could impersonate another when a downstream policy trusted the first X-Mse-Consumer value."
---

# GHSA-m4wc-gcm6-7m94: A valid consumer can impersonate another consumer when a downstream policy trusts the first X-Mse-Consumer value

## What happened
Authentication plugins appended the authenticated consumer name without removing a caller-supplied X-Mse-Consumer header, so downstream components that read the first value saw a forged identity.

## Relevance to nauth
Same class as GHSA-4jx5-gxj3-xx54. nauth removes the client's identity header before setting its own (src/headers.rs); also check it removes any other header the application might treat as identity (for example X-Forwarded-User or X-Auth-Request-Email), or document that only the JWT is authoritative.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-m4wc-gcm6-7m94
