---
id: GHSA-xj99-v483-474c
project: Elysia
category: js-web
published: 2026-11-24
severity: high
cvss: 7.5 (CVSS v3)
affected: elysia >= 1.4.23, <= 1.4.30
fixed: elysia 1.4.31
class: DoS
relevance: medium
summary: "Multipart parser: unbounded bracket indices enable sparse-array denial of service"
---

# GHSA-xj99-v483-474c: Multipart parser: unbounded bracket indices enable sparse-array denial of service

## What happened
Elysia's multipart parser accepts an attacker-controlled bracket index without any upper bound. One small form field can therefore create a sparse array with billions of logical elements. Validation or returning the parsed body causes extreme response and memory amplification and can terminate the application process.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-xj99-v483-474c
- https://github.com/advisories/GHSA-xj99-v483-474c
