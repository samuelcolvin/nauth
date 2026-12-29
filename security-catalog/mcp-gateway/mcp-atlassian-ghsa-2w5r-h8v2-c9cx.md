---
id: GHSA-2w5r-h8v2-c9cx
project: mcp-atlassian (remote MCP server)
category: mcp-gateway
published: 2026-11-08
severity: medium
cvss: unknown
affected: "< 0.24.1"
fixed: "0.24.1"
class: auth bypass (incomplete fix, path matching)
relevance: high
summary: "The SSE auth gate added in 0.23.1 matched exact paths and missed most of the mounted message endpoint."
---

# GHSA-2w5r-h8v2-c9cx: SSE auth gate in v0.23.1 misses most of the message endpoint

## What happened
The fix gated only GET /sse and POST /messages exactly, but the message endpoint was served through a Starlette Mount that also answers sub-paths and trailing-slash variants, which stayed unauthenticated.

## Relevance to nauth
Relevant to path-based decisions in nauth: authentication must be the default for every path, with an explicit public list, rather than a list of protected paths. nauth's design (auth unless public or reserved) is right; check public path matching is exact or segment-bounded.

## References
- https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-2w5r-h8v2-c9cx
