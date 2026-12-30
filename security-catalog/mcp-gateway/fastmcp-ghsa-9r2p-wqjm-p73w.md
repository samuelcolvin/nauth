---
id: GHSA-9r2p-wqjm-p73w
project: FastMCP
category: mcp-gateway
published: 2026-12-15
severity: medium
cvss: 5.3
affected: "< 1.19.0"
fixed: "1.19.0"
class: auth bypass (prototype lookup)
relevance: low
summary: "staticTokenVerifier accepted names like toString as valid bearer tokens."
---

# GHSA-9r2p-wqjm-p73w: fastmcp-ts: staticTokenVerifier accepts inherited Object.prototype names (e.g. toString) as valid bearer tokens

## What happened
The verifier looked up the presented token as a property of a plain object, so inherited Object.prototype names matched and were accepted as valid tokens.

## Relevance to nauth
nauth parses tokens into typed keys and verifies a hash (src/gateway/oauth.rs load, Key::parse). Not applicable.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-9r2p-wqjm-p73w
