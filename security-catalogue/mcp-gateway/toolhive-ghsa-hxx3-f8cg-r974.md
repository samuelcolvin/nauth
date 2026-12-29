---
id: GHSA-hxx3-f8cg-r974
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-09-21
severity: high
cvss: 8.8
affected: ">= 0.0.3, < 0.50.0"
fixed: "0.50.0"
class: authorization bypass (duplicate JSON keys)
relevance: low
summary: "Ambiguous JSON members (duplicate keys) bypassed MCP authorization and argument policies."
---

# GHSA-hxx3-f8cg-r974: Ambiguous JSON members bypass MCP authorization and argument policies

## What happened
ToolHive decoded params into a map, taking one value for a duplicated key, while the backend took the other, so policy checked a different tool or argument than the one executed.

## Relevance to nauth
nauth's own parsers should reject duplicates where it matters (parse_form does for OAuth forms). Not otherwise applicable.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-hxx3-f8cg-r974
