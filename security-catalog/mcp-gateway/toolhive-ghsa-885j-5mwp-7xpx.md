---
id: GHSA-885j-5mwp-7xpx
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-11
severity: low
cvss: unknown
affected: ">= 0.51.0, <= 0.78.1"
fixed: "0.79.0"
class: session ownership bypass (parameter confusion)
relevance: low
summary: "For legacy SSE, query names the backend read as sessionId bypassed ToolHive's session ownership check."
---

# GHSA-885j-5mwp-7xpx: SSE session ownership bypass via query names backends read as sessionId

## What happened
ToolHive checked ownership for the session named in its expected query parameter, but backends also accepted alternative spellings, so a request could name another user's session in a form ToolHive did not check.

## Relevance to nauth
nauth keeps no MCP session state; it forwards Mcp-Session-Id and a per-request JWT with sub, so the upstream can bind sessions. Worth documenting.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-885j-5mwp-7xpx
