---
id: GHSA-v3gx-9qjq-qw99
project: MCP Registry
category: mcp-oauth-jwt
published: 2026-11-27
severity: low
cvss: unknown
affected: github.com/modelcontextprotocol/registry >= 0.0.1, < 1.8.20
fixed: github.com/modelcontextprotocol/registry 1.8.20
class: resource exhaustion / DoS
relevance: medium
summary: "Generic OIDC authentication could panic when comparing object-valued claims"
---

# GHSA-v3gx-9qjq-qw99: Generic OIDC authentication could panic when comparing object-valued claims

## What happened
The MCP Registry advisory "Generic OIDC authentication could panic when comparing object-valued claims" was published on 2026-11-27. In MCP Registry server versions before v1.8.20, a generic OIDC token exchange could panic while comparing an object-valued extra claim with an object-valued rule. This required a deployment configured with an affected rule and an otherwise valid token from its trusted issuer. The confirmed impact was failure of the affected authentication request. The hosted registry uses a scalar Google Workspace domain rule. The severity is Low. Upgrade the registry server to v1.8.20 or later. Affected: github.com/modelcontextprotocol/registry >= 0.0.1, < 1.8.20. Fixed: github.com/modelcontextprotocol/registry 1.8.20.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-v3gx-9qjq-qw99
- https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-v3gx-9qjq-qw99
