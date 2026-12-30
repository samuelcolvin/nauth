---
id: GHSA-p3jh-m45x-q6fj
project: FastMCP
category: mcp-gateway
published: 2026-12-09
severity: low
cvss: unknown
affected: fastmcp >= 2.6.0, < 4.2.1; fastmcp-slim >= 3.3.0b1, < 4.2.1
fixed: fastmcp 4.2.1; fastmcp-slim 4.2.1
class: JWT validation gap
relevance: low
summary: "JWTVerifier did not check the nbf claim."
---

# GHSA-p3jh-m45x-q6fj: JWTVerifier accepts bearer tokens before their nbf (not-before) time

## What happened
Signature, exp, issuer, audience and scopes were checked, but tokens whose not-before time was in the future were accepted immediately.

## Relevance to nauth
nauth verifies Google ID tokens in src/gateway/login.rs; check exp, iat/nbf, iss and aud there. The application verifying nauth's JWT should check exp (README).

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-p3jh-m45x-q6fj
