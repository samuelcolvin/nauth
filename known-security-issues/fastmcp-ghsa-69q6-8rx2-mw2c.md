---
id: GHSA-69q6-8rx2-mw2c
project: FastMCP
category: mcp-oauth-jwt
published: 2026-12-12
severity: medium
cvss: unknown
affected: fastmcp-events >= 4.2.6, < 4.2.9
fixed: fastmcp-events 4.2.9
class: resource exhaustion / DoS
relevance: medium
summary: "Webhook verification and delivery read a receiver's whole response into memory"
---

# GHSA-69q6-8rx2-mw2c: Webhook verification and delivery read a receiver's whole response into memory

## What happened
The FastMCP advisory "Webhook verification and delivery read a receiver's whole response into memory" was published on 2026-12-12. When fastmcp-events verified a webhook subscription or delivered an event, it read the receiver's entire response, decompressed, into memory. A receiver could answer with a small compressed body that expands to gigabytes. A client allowed to register a webhook could point it at a receiver it controls and exhaust the server's memory. Servers that don't enable webhook delivery are not affected. Affected: fastmcp-events >= 4.2.6, < 4.2.9. Fixed: fastmcp-events 4.2.9.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-69q6-8rx2-mw2c
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-69q6-8rx2-mw2c
