---
id: GHSA-7c72-p4rr-wqfp
project: mcp-proxy (sparfenyuk)
category: mcp-oauth-jwt
published: 2026-11-02
severity: high
cvss: 7.5
affected: mcp-proxy >=0.13.2,<0.13.3
fixed: mcp-proxy 0.13.3
class: resource exhaustion / DoS
relevance: medium
summary: "Permitted older MCP SDK versions lack HTTP request-body limits"
---

# GHSA-7c72-p4rr-wqfp: Permitted older MCP SDK versions lack HTTP request-body limits

## What happened
The mcp-proxy (sparfenyuk) advisory "Permitted older MCP SDK versions lack HTTP request-body limits" was published on 2026-11-02. The application's pre-0.13.3 dependency constraint allowed MCP SDK 1.27.1, whose HTTP/SSE POST handlers buffer request bodies without the 4 MiB limit present in SDK 1.30.0. An actor able to reach those handlers could cause unbounded request-body allocation, creating a potential memory-exhaustion/denial-of-service condition. The published version range is limited to the reproduced mcp-proxy 0.13.2 application with an allowed older SDK. Affected: mcp-proxy >=0.13.2,<0.13.3. Fixed: mcp-proxy 0.13.3.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-7c72-p4rr-wqfp
- https://github.com/sparfenyuk/mcp-proxy/security/advisories/GHSA-7c72-p4rr-wqfp
