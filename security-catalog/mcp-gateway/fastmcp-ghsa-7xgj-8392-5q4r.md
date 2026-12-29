---
id: GHSA-7xgj-8392-5q4r
project: FastMCP
category: mcp-gateway
published: 2026-10-20
severity: medium
cvss: 6.8
affected: fastmcp >= 3.0.0, < 3.4.10; fastmcp >= 4.0.0, < 4.1.2; fastmcp-slim >= 3.0.0, < 3.4.10; fastmcp-slim >= 4.0.0, < 4.1.2
fixed: fastmcp 3.4.10; fastmcp 4.1.2; fastmcp-slim 3.4.10; fastmcp-slim 4.1.2
class: authorization bypass
relevance: low
summary: "Authorization rules changed by a server transform were skipped on direct calls."
---

# GHSA-7xgj-8392-5q4r: Post-transform component authorization is skipped on direct calls

## What happened
A transform could change the metadata a component's authorization check used, and direct calls evaluated the pre-transform rule, so callers could reach components they should not.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-7xgj-8392-5q4r
