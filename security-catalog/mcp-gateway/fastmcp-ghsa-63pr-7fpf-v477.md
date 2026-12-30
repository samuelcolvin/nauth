---
id: GHSA-63pr-7fpf-v477
project: FastMCP
category: mcp-gateway
published: 2026-10-16
severity: medium
cvss: 6.5
affected: fastmcp < 3.4.8; fastmcp >= 4.0.0, < 4.0.11
fixed: fastmcp 3.4.8; fastmcp 4.0.11
class: missing authentication
relevance: low
summary: "Component manager enable and disable routes skipped the auth provider when required_scopes was unset."
---

# GHSA-63pr-7fpf-v477: Component manager enable/disable routes skip the server auth provider when required_scopes is unset

## What happened
set_up_component_manager defaulted to no scopes, and in that case the management routes were registered without authentication, letting unauthenticated users enable or disable components.

## Relevance to nauth
Check that nauth's admin routes always require admin credentials regardless of configuration (src/admin/api.rs, src/endpoints.rs).

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-63pr-7fpf-v477
