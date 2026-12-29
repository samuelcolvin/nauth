---
id: GHSA-vgf8-3685-66j9
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-08-25
severity: high
cvss: unknown
affected: "0.9.0"
fixed: v1.0.5
class: token audience / environment isolation
relevance: high
summary: "OAuth tokens minted in a lower (DEV) environment were accepted by higher (UAT/PROD) environments."
---

# GHSA-vgf8-3685-66j9: [Security] OAuth token from lower environment works in higher environments

## What happened
Tokens issued by one deployment validated in others because they shared signing configuration and did not check issuer or audience per environment, breaking isolation between environments.

## Relevance to nauth
Relevant: nauth's identity JWT uses iss and aud equal to the site URL, and keys derive from NAUTH_SECRET. Operators who reuse NAUTH_SECRET across staging and production would get the same keys; check that nauth's own bearer tokens are bound to the store/site and document that each environment needs its own secret. The application must verify aud (README already says so).

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-vgf8-3685-66j9
