---
id: GHSA-6gh9-rqmj-453h
project: FastMCP
category: mcp-oauth-jwt
published: 2026-12-12
severity: medium
cvss: unknown
affected: fastmcp >= 3.2.0, < 3.4.14; fastmcp-slim >= 3.3.0b1, < 3.4.14; fastmcp >= 4.0.0, < 4.2.9; fastmcp-slim >= 4.0.0, < 4.2.9
fixed: fastmcp 3.4.14; fastmcp-slim 3.4.14; fastmcp 4.2.9; fastmcp-slim 4.2.9
class: other
relevance: low
summary: "OpenAPI tools expanded an object argument for a string parameter into extra query and cookie parameters"
---

# GHSA-6gh9-rqmj-453h: OpenAPI tools expanded an object argument for a string parameter into extra query and cookie parameters

## What happened
The FastMCP advisory "OpenAPI tools expanded an object argument for a string parameter into extra query and cookie parameters" was published on 2026-12-12. OpenAPI tools serialized exploded form-style query (and, on 4.x, cookie) parameters by expanding an object value into one parameter per property, deciding from the runtime value rather than the declared schema. An object passed for a parameter declared as a string reached the upstream API as parameters the operation never declared, or as a second copy of a parameter that a tool transform hides and pins. Affected: fastmcp >= 3.2.0, < 3.4.14; fastmcp-slim >= 3.3.0b1, < 3.4.14; fastmcp >= 4.0.0, < 4.2.9; fastmcp-slim >= 4.0.0, < 4.2.9. Fixed: fastmcp 3.4.14; fastmcp-slim 3.4.14; fastmcp 4.2.9; fastmcp-slim 4.2.9.

## Relevance to nauth
No matching code path in nauth was identified; recorded for completeness of the MCP/OAuth ecosystem review.

## References
- https://github.com/advisories/GHSA-6gh9-rqmj-453h
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-6gh9-rqmj-453h
