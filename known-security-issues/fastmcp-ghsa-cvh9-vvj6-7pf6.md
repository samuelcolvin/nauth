---
id: GHSA-cvh9-vvj6-7pf6
project: FastMCP
category: mcp-gateway
published: 2026-12-15
severity: medium
cvss: unknown
affected: fastmcp < 3.4.16; fastmcp >= 4.0.0a1, < 4.2.10; fastmcp-slim >= 3.3.0b1, < 3.4.16; fastmcp-slim >= 4.0.0a1, < 4.2.10
fixed: fastmcp 3.4.16; fastmcp 4.2.10; fastmcp-slim 3.4.16; fastmcp-slim 4.2.10
class: path confusion
relevance: low
summary: "Encoded slashes in OpenAPI path parameters could route tool calls to undeclared backend endpoints."
---

# GHSA-cvh9-vvj6-7pf6: Encoded slashes in OpenAPI path parameters can route MCP tool calls to undeclared backend endpoints

## What happened
A slash in a string path parameter was percent-encoded as %2F, but backends that decode %2F before routing treated it as a separator, so a caller could reach endpoints the spec did not expose.

## Relevance to nauth
Related to nauth's path handling: nauth forwards the raw path and its public-path decisions must treat %2F the way the upstream does. Check src/path.rs rejects or consistently handles encoded slashes and dot segments.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-cvh9-vvj6-7pf6
