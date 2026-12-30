---
id: GHSA-g68f-5cvg-88p3
project: Remix
category: js-web
published: 2026-12-16
severity: high
cvss: 7.5 (CVSS v3)
affected: "@remix-run/multipart-parser < 1.1.3"
fixed: "@remix-run/multipart-parser 1.1.3"
class: DoS
relevance: medium
summary: "Denial of service in @remix-run/multipart-parser"
---

# GHSA-g68f-5cvg-88p3: Denial of service in @remix-run/multipart-parser

## What happened
Parsing certain multipart requests can consume excessive CPU on Bun, Deno, and other runtimes that use the affected boundary search. Applications that accept multipart uploads from untrusted clients may become unresponsive. If you install remix instead of @remix-run/multipart-parser directly, upgrade to remix@3.4.0 or later, which requires the patched version. On earlier remix 3.x releases, updating your lockfile so that @remix-run/multipart-parser resolves to 1.1.3 or later also picks up the fix.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/remix-run/remix/security/advisories/GHSA-g68f-5cvg-88p3
- https://github.com/advisories/GHSA-g68f-5cvg-88p3
