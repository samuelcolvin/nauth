---
id: GHSA-9g36-v347-4qg8
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-11-30
severity: medium
cvss: 5.9
affected: ">= 0.8.1, < 0.71.0"
fixed: "0.71.0"
class: denial of service
relevance: low
summary: "Every authorize request stored a pending authorization with no cap."
---

# GHSA-9g36-v347-4qg8: Uncapped pending authorizations let anyone exhaust authserver memory

## What happened
Unauthenticated GET /oauth/authorize requests naming a valid client and redirect URI each stored server-side state, allowing memory exhaustion.

## Relevance to nauth
nauth seals pending authorization state into the consent form rather than storing it (ConsentRequest in src/gateway/oauth.rs). No action needed.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-9g36-v347-4qg8
