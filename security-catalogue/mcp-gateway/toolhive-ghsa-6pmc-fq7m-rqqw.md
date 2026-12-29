---
id: GHSA-6pmc-fq7m-rqqw
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-26
severity: medium
cvss: 5
affected: ">= 0.5.2, < 0.57.0"
fixed: "0.57.0"
class: session ownership not checked on every request
relevance: medium
summary: "vMCP checked session ownership only inside call handlers, not on every session-bearing request."
---

# GHSA-6pmc-fq7m-rqqw: Session ownership is checked only inside the call handlers, not on every request

## What happened
The per-request validation confirmed the session existed but not who owned it, so other methods on another user's session went through.

## Relevance to nauth
nauth keeps no MCP session state; it forwards Mcp-Session-Id and a per-request JWT with sub, so the upstream can bind sessions. Worth documenting.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-6pmc-fq7m-rqqw
