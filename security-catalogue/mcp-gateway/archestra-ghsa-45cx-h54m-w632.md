---
id: GHSA-45cx-h54m-w632
project: Archestra
category: mcp-gateway
published: 2026-10-14
severity: medium
cvss: 6.8
affected: archestra platform < platform-v1.3.73; archestra platform >= platform-v1.4.0-rc.0, <= platform-v1.4.0-rc.39
fixed: archestra platform platform-v1.3.73; archestra platform unknown
class: CORS misconfiguration / session hijack
relevance: medium
summary: "The default CORS config allowed all origins with credentials, letting other sites act with users' sessions."
---

# GHSA-45cx-h54m-w632: Cross-Origin Session Hijacking via Wildcard CORS with Credentials

## What happened
Out of the box Archestra reflected any origin with credentials true while session cookies were SameSite=Lax, so a malicious site could make credentialed API calls and read the responses.

## Relevance to nauth
Check nauth sends no Access-Control-Allow-Credentials on its endpoints and never reflects Origin. OAuth metadata and JWKS may allow any origin, but without credentials.

## References
- https://github.com/archestra-ai/archestra/security/advisories/GHSA-45cx-h54m-w632
