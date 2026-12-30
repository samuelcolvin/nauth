---
id: GHSA-w35h-j57v-qf63
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-11-30
severity: medium
cvss: 5.9
affected: ">= 0.45.0, < 0.71.0"
fixed: "0.71.0"
class: denial of service
relevance: low
summary: "DCR requests with inline jwks containing RSA private keys exhausted CPU."
---

# GHSA-w35h-j57v-qf63: Unauthenticated DCR requests exhaust CPU via RSA private keys in jwks

## What happened
The registration endpoint decoded whole inline JWK sets, including expensive private key validation, for unauthenticated requests.

## Relevance to nauth
nauth ignores jwks in DCR and registers public clients only (src/gateway/oauth.rs register). No action needed.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-w35h-j57v-qf63
