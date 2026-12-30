---
id: GHSA-w5cr-42f9-wc6f
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-11
severity: medium
cvss: 5.9
affected: "<= 0.78.1"
fixed: "0.79.0"
class: pre-auth denial of service
relevance: low
summary: "The embedded authorization server parsed JWS inputs with x5c chains and headers of any size before checking signatures."
---

# GHSA-w5cr-42f9-wc6f: Pre-auth OOM of vMCP: IsUnsafeJWS accepts x5c and JWS headers of any size

## What happened
Client assertions, request objects and JWT bearer grants were parsed in full before verification, so oversized headers or certificate chains exhausted memory without authentication.

## Relevance to nauth
nauth's OAuth endpoints are rate-limited and store little: nauth does not accept client assertions, request objects or JWT bearer grants, and its form parser rejects duplicate parameters (src/gateway/oauth.rs). Check request bodies are size-limited.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-w5cr-42f9-wc6f
