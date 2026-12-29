---
id: GHSA-h497-rjj5-w9xr
project: Elysia
category: js-web
published: 2026-11-24
severity: high
cvss: 7.5 (CVSS v3)
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: DoS
relevance: medium
summary: "Unauthenticated DoS via unbounded FormData array index (sparse-array allocation in multipart parser)"
---

# GHSA-h497-rjj5-w9xr: Unauthenticated DoS via unbounded FormData array index (sparse-array allocation in multipart parser)

## What happened
Unauthenticated denial-of-service in Elysia's multipart/form-data parser. An attacker can send a single POST request with a form field name of the form items[N]=x where N is a large integer (e.g., 99999999). Elysia calls parseInt(N, 10) with no upper bound and assigns into a JavaScript array at that index, producing a sparse array with .length === N+1. When body-schema validation subsequently fails, Elysia invokes JSON.stringify on the parsed body inside the ValidationError constructor, iterating all N+1 slots.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-h497-rjj5-w9xr
- https://github.com/advisories/GHSA-h497-rjj5-w9xr
