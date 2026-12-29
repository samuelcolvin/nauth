---
id: GHSA-rxhc-fwc2-57jq
project: MCP Registry
category: mcp-oauth-jwt
published: 2026-11-27
severity: low
cvss: unknown
affected: github.com/modelcontextprotocol/registry >= 0.0.1, < 1.7.7
fixed: github.com/modelcontextprotocol/registry 1.7.7
class: resource exhaustion / DoS
relevance: medium
summary: "Generic OIDC authentication can panic when matching list-valued claims"
---

# GHSA-rxhc-fwc2-57jq: Generic OIDC authentication can panic when matching list-valued claims

## What happened
The MCP Registry advisory "Generic OIDC authentication can panic when matching list-valued claims" was published on 2026-11-27. MCP Registry deployments using generic OpenID Connect (OIDC) could fail a token exchange when both a configured extra-claim rule and the corresponding claim in a trusted token contained lists of scalar values, such as group names. The comparison could panic during that request. This finding concerns availability of the affected login flow. Versions >= 0.0.1, < 1.7.7 are affected. Upgrade to v1.7.7 or later for the scalar-list fix. The matcher compares the individual values and accepts a list when it contains an allowed value. Fix #1238 · v1.7.7 release Affected: github.com/modelcontextprotocol/registry >= 0.0.1, < 1.7.7. Fixed: github.com/modelcontextprotocol/registry 1.7.7.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-rxhc-fwc2-57jq
- https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-rxhc-fwc2-57jq
