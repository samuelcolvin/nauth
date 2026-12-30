---
id: GHSA-c3q8-4mcq-p7vg
project: FastMCP
category: mcp-oauth-jwt
published: 2026-10-16
severity: medium
cvss: unknown
affected: fastmcp >= 3.2.0, < 3.4.8; fastmcp >= 4.0.0, < 4.0.11
fixed: fastmcp 3.4.8; fastmcp 4.0.11
class: authorization bypass
relevance: medium
summary: "Hashed FastMCPApp tool calls bypass disable and allowlist visibility rules"
---

# GHSA-c3q8-4mcq-p7vg: Hashed FastMCPApp tool calls bypass disable and allowlist visibility rules

## What happened
The FastMCP advisory "Hashed FastMCPApp tool calls bypass disable and allowlist visibility rules" was published on 2026-10-16. A FastMCPApp backend tool excluded by server.enable(..., only=True) or server.disable(...) disappears from tools/list and cannot be called by its display name, but remains executable through its deterministic hashed backend name. The hashed dispatch path skips effective visibility filtering. Explicit component auth= checks still apply. Verified against published fastmcp 3.4.6 and 4.0.10 and repository commit d7a3c93877fae50919bdf9e06274220f04cbc6e6 (2026-10-02). Earliest affected release is unknown. No live third-party server was tested. Affected: fastmcp >= 3.2.0, < 3.4.8; fastmcp >= 4.0.0, < 4.0.11. Fixed: fastmcp 3.4.8; fastmcp 4.0.11.

## Relevance to nauth
nauth's equivalent decision is the per-request access check in src/gateway/auth.rs (session cookie, bearer token, ?auth= link, admin client scopes). Check that every route, including the admin API under `/auth/admin`, goes through that one check, and that the path check in src/path.rs runs before it.

## References
- https://github.com/advisories/GHSA-c3q8-4mcq-p7vg
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-c3q8-4mcq-p7vg
