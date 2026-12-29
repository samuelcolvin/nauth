---
id: GHSA-5jqq-p5jq-4ph6
project: FastMCP
category: mcp-oauth-jwt
published: 2026-12-15
severity: medium
cvss: unknown
affected: "@prefecthq/fastmcp-ts < 1.19.0"
fixed: "@prefecthq/fastmcp-ts 1.19.0"
class: path normalization / encoded path confusion
relevance: medium
summary: "fastmcp-ts: OpenAPI path parameters can reach endpoints the spec does not declare"
---

# GHSA-5jqq-p5jq-4ph6: fastmcp-ts: OpenAPI path parameters can reach endpoints the spec does not declare

## What happened
The FastMCP advisory "fastmcp-ts: OpenAPI path parameters can reach endpoints the spec does not declare" was published on 2026-12-15. createOpenAPIServer in @prefecthq/fastmcp-ts let a tool caller choose a path parameter value that sent the request to an endpoint the OpenAPI spec doesn't declare. Path values were percent-encoded, but that didn't keep them inside their segment. An id of .. for /items/{id}/info requested /info, whatever the backend. A slash was sent as %2F, which backends that decode the path before routing treat as a separator, so a/admin for /items/{id} could reach /items/a/admin. Affected: @prefecthq/fastmcp-ts < 1.19.0. Fixed: @prefecthq/fastmcp-ts 1.19.0.

## Relevance to nauth
nauth checks request paths with src/path.rs (path::check) before routing and proxying to the upstream. Confirm that encoded slashes, dot segments and percent-encoded dots are refused, or normalized exactly as the upstream will read them, so a path nauth allows cannot reach a different upstream route.

## References
- https://github.com/advisories/GHSA-5jqq-p5jq-4ph6
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-5jqq-p5jq-4ph6
