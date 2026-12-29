---
id: GHSA-6wqq-f7gp-pcm7
project: Elysia
category: js-web
published: 2026-11-24
severity: medium
cvss: 5.3 (CVSS v3)
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: DoS
relevance: medium
summary: "Unauthenticated DoS via unbounded nested-key depth in FormData parser (JSON.stringify RangeError)"
---

# GHSA-6wqq-f7gp-pcm7: Unauthenticated DoS via unbounded nested-key depth in FormData parser (JSON.stringify RangeError)

## What happened
Unauthenticated resource-exhaustion DoS in Elysia's multipart/form-data parser. An attacker can send a POST request with a form field whose name contains thousands of .-separated segments (e.g., k0.k1.k2...k9999=value). Elysia's setNestedValue splits on . with no depth cap and constructs a deeply nested object. When body-schema validation fails, JSON.stringify in the ValidationError constructor recurses over that object and throws RangeError: Maximum call stack size exceeded.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-6wqq-f7gp-pcm7
- https://github.com/advisories/GHSA-6wqq-f7gp-pcm7
