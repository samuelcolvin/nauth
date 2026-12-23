---
id: GHSA-j4mm-jcg5-fw93
project: FastMCP
category: mcp-oauth-jwt
published: 2026-12-12
severity: high
cvss: unknown
affected: fastmcp >= 2.2.0, < 3.4.14; fastmcp-slim >= 3.3.0b1, < 3.4.14; fastmcp >= 4.0.0, < 4.2.9; fastmcp-slim >= 4.0.0, < 4.2.9
fixed: fastmcp 3.4.14; fastmcp-slim 3.4.14; fastmcp 4.2.9; fastmcp-slim 4.2.9
class: resource exhaustion / DoS
relevance: medium
summary: "Regular expression denial of service in URI-template resource matching"
---

# GHSA-j4mm-jcg5-fw93: Regular expression denial of service in URI-template resource matching

## What happened
The FastMCP advisory "Regular expression denial of service in URI-template resource matching" was published on 2026-12-12. Resource templates that split one path segment among several variables, such as pkg://{name}@{major}.{minor}.{patch}, were matched with a regular expression that backtracks polynomially on a URI that doesn't match. A resources/read for a crafted URI of about 2 KB held the event loop for over ten seconds. Any client able to send resources/read to a server exposing such a template could stall the server for every other client with a few requests. Templates whose variables each occupy their own path segment are not affected. Affected: fastmcp >= 2.2.0, < 3.4.14; fastmcp-slim >= 3.3.0b1, < 3.4.14; fastmcp >= 4.0.0, < 4.2.9; fastmcp-slim >= 4.0.0, < 4.2.9. Fixed: fastmcp 3.4.14; fastmcp-slim 3.4.14; fastmcp 4.2.9; fastmcp-slim 4.2.9.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-j4mm-jcg5-fw93
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-j4mm-jcg5-fw93
