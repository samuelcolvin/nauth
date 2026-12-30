---
id: GHSA-5p52-q7pq-9fq2
project: rmcp (MCP Rust SDK)
category: mcp-oauth-jwt
published: 2026-10-22
severity: medium
cvss: unknown
affected: rmcp >= 2.0.0, <= 3.6.0
fixed: rmcp 3.7.0
class: MCP client OAuth discovery trust
relevance: low
summary: "OAuth authorization-server metadata SSRF filter checks host strings, not resolved addresses (incomplete fix of GHSA-c9xm-49cp-xcr9)"
---

# GHSA-5p52-q7pq-9fq2: OAuth authorization-server metadata SSRF filter checks host strings, not resolved addresses (incomplete fix of GHSA-c9xm-49cp-xcr9)

## What happened
The rmcp (MCP Rust SDK) advisory "OAuth authorization-server metadata SSRF filter checks host strings, not resolved addresses (incomplete fix of GHSA-c9xm-49cp-xcr9)" was published on 2026-10-22. The fix for GHSA-c9xm-49cp-xcr9 (#935) closed the resource_metadata path with a same-origin requirement, but the authorization_servers path it also hardened is guarded by a host-string denylist only. A hostname that resolves to a disallowed address passes the check, and the client fetches it. is_allowed_authorization_server_metadata_url (crates/rmcp/src/transport/auth.rs) guards authorization-server metadata URLs with is_disallowed_metadata_host. Affected: rmcp >= 2.0.0, <= 3.6.0. Fixed: rmcp 3.7.0.

## Relevance to nauth
This is a client-side flaw; nauth is the authorization server and protected resource, not an MCP client. What matters on nauth's side is that its metadata (src/gateway/oauth.rs protected_resource and authorization_server_metadata) names exactly the site origin as resource and issuer, so clients that do validate can bind to it.

## References
- https://github.com/advisories/GHSA-5p52-q7pq-9fq2
- https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-5p52-q7pq-9fq2
