---
id: GHSA-2qh8-g8rv-3mx5
project: FastMCP
category: mcp-gateway
published: 2026-10-16
severity: high
cvss: unknown
affected: fastmcp >= 3.0.0b2, < 3.4.8; fastmcp >= 4.0.0a1, < 4.0.0b4
fixed: fastmcp 3.4.8; fastmcp 4.0.0b4
class: denial of service (unbounded store)
relevance: medium
summary: "The unbounded CIMD document cache and client store let unauthenticated callers exhaust OAuthProxy resources."
---

# GHSA-2qh8-g8rv-3mx5: Unbounded CIMD document cache and client store allow unauthenticated resource exhaustion in OAuthProxy

## What happened
Client ID Metadata Document fetches were triggered from public endpoints and cached without limits, and registered clients were stored without caps.

## Relevance to nauth
nauth caps registered clients (limits.registered_clients) and rate-limits /register (src/gateway/oauth.rs register). It has no CIMD support. Check the cap also bounds storage per request (redirect_uris max 10, metadata strings max 500 chars, which nauth enforces).

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-2qh8-g8rv-3mx5
