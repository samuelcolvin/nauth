---
id: GHSA-53cj-f5h2-r9x2
project: FastMCP
category: mcp-gateway
published: 2026-12-04
severity: medium
cvss: 5.3
affected: fastmcp >= 3.0.0, < 3.4.13; fastmcp >= 4.0.0, < 4.2.7; fastmcp-slim >= 3.3.0, < 3.4.13; fastmcp-slim >= 4.0.0, < 4.2.7
fixed: fastmcp 3.4.13; fastmcp 4.2.7; fastmcp-slim 3.4.13; fastmcp-slim 4.2.7
class: authorization bypass (URI canonicalisation)
relevance: low
summary: "A percent-encoded or fragment-suffixed URI could read a resource that the gateway's authorization denied."
---

# GHSA-53cj-f5h2-r9x2: A percent-encoded or fragment-suffixed URI reads a resource the gateway denies (resource authorization and the GHSA-7xgj shadow guard compare the raw URI string)

## What happened
Resource authorization compared the raw URI string, while the mounted or proxied backend decoded it, so an encoded variant of a denied URI passed the check and was served.

## Relevance to nauth
nauth does not authorize MCP resources. The canonicalisation lesson applies to public-path matching (src/path.rs).

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-53cj-f5h2-r9x2
