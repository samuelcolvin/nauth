---
id: GHSA-hrhv-3p8p-5744
project: Elysia
category: js-web
published: 2026-11-24
severity: high
cvss: unknown
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: DoS
relevance: low
summary: "Denial of Service via Unbounded Array Index in multipart/form-data Field Names"
---

# GHSA-hrhv-3p8p-5744: Denial of Service via Unbounded Array Index in multipart/form-data Field Names

## What happened
Type: CWE-770/CWE-400. Denial of Service via single-request CPU exhaustion Auth required: No User interaction: None Consequence: unauthenticated remote DoS against any route whose multipart/form-data body schema contains an array field (a common pattern - tag lists, multi-file metadata, multi-select form fields)

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-hrhv-3p8p-5744
- https://github.com/advisories/GHSA-hrhv-3p8p-5744
