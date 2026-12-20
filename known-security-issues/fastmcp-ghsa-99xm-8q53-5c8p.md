---
id: GHSA-99xm-8q53-5c8p
project: FastMCP
category: mcp-gateway
published: 2026-10-16
severity: medium
cvss: unknown
affected: fastmcp >= 4.0.0, < 4.1.0; fastmcp < 3.4.9
fixed: fastmcp 4.1.0; fastmcp 3.4.9
class: SSRF / path traversal (incomplete fix)
relevance: low
summary: "OpenAPI path parameters set to .. still reached other backend routes after the CVE-2026-32871 fix."
---

# GHSA-99xm-8q53-5c8p: OpenAPI path parameters set to `..` reach other backend routes (incomplete fix for CVE-2026-32871)

## What happened
FastMCP encoded .. as %2E%2E, but ordinary HTTP servers decode and normalise it, so callers could still escape the intended path.

## Relevance to nauth
nauth does not translate MCP calls into REST requests; it forwards the client's request unchanged. Not applicable.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-99xm-8q53-5c8p
