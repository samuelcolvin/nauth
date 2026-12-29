---
id: GHSA-hpvc-wj3g-h9p8
project: NestJS
category: js-web
published: 2026-11-12
severity: high
cvss: unknown
affected: "@nestjs/platform-fastify >= 12.1.0, < 12.1.3"
fixed: "@nestjs/platform-fastify 12.1.3"
class: DoS
relevance: medium
summary: "Blocked event loop via sparse array field names on the Fastify adapter"
---

# GHSA-hpvc-wj3g-h9p8: Blocked event loop via sparse array field names on the Fastify adapter

## What happened
The multipart parser of @nestjs/platform-fastify could take time proportional to the largest array index in a field name, not to the number of fields sent. A single small request could block the event loop for a long time, and some field names made the request fail with a 500.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/nestjs/nest/security/advisories/GHSA-hpvc-wj3g-h9p8
- https://github.com/advisories/GHSA-hpvc-wj3g-h9p8
