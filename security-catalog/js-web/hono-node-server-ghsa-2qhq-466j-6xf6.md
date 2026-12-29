---
id: GHSA-2qhq-466j-6xf6
project: Hono (@hono/node-server)
category: js-web
published: 2026-12-15
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@hono/node-server < 2.1.13; @hono/node-server < 1.19.20"
fixed: "@hono/node-server 2.1.13; @hono/node-server 1.19.20"
class: header / response injection
relevance: low
summary: "Percent-encoded dot segments in the request path are resolved, bypassing path-based access control at a reverse proxy"
---

# GHSA-2qhq-466j-6xf6: Percent-encoded dot segments in the request path are resolved, bypassing path-based access control at a reverse proxy

## What happened
@hono/node-server passes the raw request-target to the WHATWG URL parser, which treats a percent-encoded dot (%2e) like a literal one and resolves the dot segment. An encoded .. segment therefore removes the segment before it, and the application routes on a different path than the one in the request. A reverse proxy that does not decode %2e before matching applies its path-based rules to the original path, so the request reaches a route the proxy is meant to block.

## Relevance to nauth
nauth streams responses such as SSE through unchanged; it neither adds nor removes this injection risk, which lives in how the app builds event fields.

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-2qhq-466j-6xf6
- https://github.com/advisories/GHSA-2qhq-466j-6xf6
