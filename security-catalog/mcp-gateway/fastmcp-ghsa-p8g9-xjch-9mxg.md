---
id: GHSA-p8g9-xjch-9mxg
project: FastMCP
category: mcp-gateway
published: 2026-10-16
severity: high
cvss: unknown
affected: fastmcp >= 2.6.0, < 3.4.9; fastmcp >= 4.0.0a1, < 4.1.0
fixed: fastmcp 3.4.9; fastmcp 4.1.0
class: denial of service / amplification
relevance: low
summary: "Each unknown JWT kid triggered a JWKS refetch, amplifying unauthenticated traffic to the identity provider."
---

# GHSA-p8g9-xjch-9mxg: Unknown JWT key IDs each trigger a JWKS fetch in JWTVerifier, amplifying unauthenticated traffic to the identity provider

## What happened
There was no negative cache or cooldown, so tokens with random kids caused a fetch of the IdP's JWKS per request.

## Relevance to nauth
nauth refetches Google's keys on unknown kid at most once a minute (src/gateway/login.rs comment on find). Correct; no action needed.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-p8g9-xjch-9mxg
