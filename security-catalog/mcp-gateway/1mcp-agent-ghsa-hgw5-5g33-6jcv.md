---
id: GHSA-hgw5-5g33-6jcv
project: 1MCP agent
category: mcp-gateway
published: 2026-11-18
severity: high
cvss: unknown
affected: ">= 0.11.0, <= 0.39.3"
fixed: "0.39.4"
class: session hijack
relevance: medium
summary: "Streamable HTTP sessions could be reused by a different authenticated client."
---

# GHSA-hgw5-5g33-6jcv: Streamable HTTP sessions could be reused across authenticated clients

## What happened
Session ids were not bound to the client that created them, so another client that learned an id could use the session across authorization boundaries.

## Relevance to nauth
Upstream concern for nauth deployments: bind Mcp-Session-Id to the JWT sub. nauth could optionally help by refusing a session id first seen with a different user, but it currently keeps no session state.

## References
- https://github.com/1mcp-app/agent/security/advisories/GHSA-hgw5-5g33-6jcv
