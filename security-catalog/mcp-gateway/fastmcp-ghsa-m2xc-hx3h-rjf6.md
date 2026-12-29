---
id: GHSA-m2xc-hx3h-rjf6
project: FastMCP
category: mcp-gateway
published: 2026-10-16
severity: medium
cvss: 6.1
affected: ">= 2.5.0, < 3.4.8"
fixed: "3.4.8"
class: credential forwarding
relevance: low
summary: "The OpenAPI provider forwarded the incoming Cookie header to third-party backends."
---

# GHSA-m2xc-hx3h-rjf6: Sensitive Cookie header forwarded to third-party OpenAPI backends

## What happened
Requests built from an OpenAPI spec included the MCP request's Cookie header, leaking session cookies to the REST backend named in the spec.

## Relevance to nauth
nauth strips its own cookies from the forwarded Cookie header (strip_session_cookie in src/headers.rs) and keeps the application's cookies, which is correct for a same-site reverse proxy.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-m2xc-hx3h-rjf6
