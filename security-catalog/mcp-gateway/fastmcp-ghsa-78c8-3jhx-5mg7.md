---
id: GHSA-78c8-3jhx-5mg7
project: FastMCP
category: mcp-gateway
published: 2026-11-21
severity: medium
cvss: 4.8
affected: ">= 2.13.0, <= 4.2.3"
fixed: "4.2.4"
class: authorization code replay (race)
relevance: high
summary: "OAuthProxy could redeem one authorization code twice under concurrency."
---

# GHSA-78c8-3jhx-5mg7: OAuthProxy redeems one authorization code more than once under concurrency

## What happened
Codes were consumed with a non-atomic get then delete, so two concurrent token requests could both read the code before either deleted it, yielding two token sets.

## Relevance to nauth
Directly relevant: nauth consumes codes and refresh tokens with use_once, a conditional update through store.consume (src/gateway/oauth.rs). Check that consume is atomic on every store backend (S3, GCS, Azure, directory), for example by conditional writes on version or ETag, and that a lost race revokes the family.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-78c8-3jhx-5mg7
