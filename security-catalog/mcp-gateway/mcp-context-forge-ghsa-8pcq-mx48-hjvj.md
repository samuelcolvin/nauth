---
id: GHSA-8pcq-mx48-hjvj
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-08-25
severity: critical
cvss: 9.8
affected: "< v1.0.7"
fixed: v1.0.7
class: hardcoded secret / auth bypass
relevance: medium
summary: "docker-compose shipped a publicly known JWT secret as the fallback, allowing forged platform-admin tokens."
---

# GHSA-8pcq-mx48-hjvj: Default JWT Secret in Docker Compose Enables Forged Platform-Admin Tokens

## What happened
The Docker Compose file used a fixed HMAC JWT secret as the default when none was set, so deployments started from it accepted tokens anyone could sign, including platform-admin tokens.

## Relevance to nauth
Check nauth's Dockerfile, examples and docs never ship a usable NAUTH_SECRET and that nauth fails closed when it is missing.

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-8pcq-mx48-hjvj
