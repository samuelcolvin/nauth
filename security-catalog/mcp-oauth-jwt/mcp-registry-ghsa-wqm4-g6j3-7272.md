---
id: GHSA-wqm4-g6j3-7272
project: MCP Registry
category: mcp-oauth-jwt
published: 2026-11-27
severity: medium
cvss: unknown
affected: mcp-publisher < 1.6.0
fixed: mcp-publisher 1.6.0
class: information disclosure / logging
relevance: medium
summary: "mcp-publisher login could leave credentials in the project directory"
---

# GHSA-wqm4-g6j3-7272: mcp-publisher login could leave credentials in the project directory

## What happened
The MCP Registry advisory "mcp-publisher login could leave credentials in the project directory" was published on 2026-11-27. Before v1.6.0, the GitHub login flow in mcp-publisher could write intermediate credentials to files in the current working directory. If that directory was committed or packaged for distribution, those files could be shared with it. A recipient of a still-valid credential could exercise its permissions until expiry or revocation. Credential files were reported in published packages. Upgrade mcp-publisher to v1.6.0 or later. Affected: mcp-publisher < 1.6.0. Fixed: mcp-publisher 1.6.0.

## Relevance to nauth
Check that nauth never logs bearer tokens, the ?auth= query value, cookies or provider secrets. Request spans in src/server.rs record only the path, and tracing calls in src/gateway/oauth.rs log client IDs and user IDs, not secrets.

## References
- https://github.com/advisories/GHSA-wqm4-g6j3-7272
- https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-wqm4-g6j3-7272
