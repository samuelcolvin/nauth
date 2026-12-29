---
id: GHSA-h5gr-pxqp-9m3f
project: Higress
category: mcp-gateway
published: 2026-11-06
severity: high
cvss: unknown
affected: ">= 2.1.0, <= 2.2.4"
fixed: unknown
class: authorization bypass via alternate route
relevance: low
summary: "The allowTools MCP policy applied only to its route, so the same MCP backend reached through a plain HTTP route bypassed it."
---

# GHSA-h5gr-pxqp-9m3f: allowTools MCP policy is route-scoped; a plain HTTP route to the same backend bypasses it

## What happened
Tool-level policy was attached to one route. If the MCP backend was also reachable through an ordinary route on the same gateway, identical JSON-RPC requests sent there were not filtered.

## Relevance to nauth
nauth applies the same authentication to every non-public path of the one upstream. Check that public_paths configuration cannot expose the MCP endpoint by prefix overlap.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-h5gr-pxqp-9m3f
