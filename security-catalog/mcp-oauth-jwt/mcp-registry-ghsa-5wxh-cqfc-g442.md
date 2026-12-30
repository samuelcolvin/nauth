---
id: GHSA-5wxh-cqfc-g442
project: MCP Registry
category: mcp-oauth-jwt
published: 2026-11-27
severity: low
cvss: unknown
affected: github.com/modelcontextprotocol/registry >= 0.0.1, < 1.8.19
fixed: github.com/modelcontextprotocol/registry 1.8.19
class: authorization bypass
relevance: medium
summary: "Registry writes could repeat package ownership checks within a single request"
---

# GHSA-5wxh-cqfc-g442: Registry writes could repeat package ownership checks within a single request

## What happened
The MCP Registry advisory "Registry writes could repeat package ownership checks within a single request" was published on 2026-11-27. In affected versions of the MCP Registry server, an authorized publisher or editor could cause the registry to repeat package ownership checks within a single write. With registry validation enabled, the extra lookups consumed upstream request capacity and could delay completion of the write. The Low severity rating reflects the demonstrated impact on validation work and the requirement for write permission. Production-wide availability impact has not been established. Affected: github.com/modelcontextprotocol/registry >= 0.0.1, < 1.8.19. Fixed: github.com/modelcontextprotocol/registry 1.8.19.

## Relevance to nauth
nauth's equivalent decision is the per-request access check in src/gateway/auth.rs (session cookie, bearer token, ?auth= link, admin client scopes). Check that every route, including the admin API under `/auth/admin`, goes through that one check, and that the path check in src/path.rs runs before it.

## References
- https://github.com/advisories/GHSA-5wxh-cqfc-g442
- https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-5wxh-cqfc-g442
