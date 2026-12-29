---
id: GHSA-h94v-c5rc-3pxm
project: NestJS
category: js-web
published: 2026-11-12
severity: high
cvss: unknown
affected: "@nestjs/platform-fastify >= 12.1.0, < 12.5.0"
fixed: "@nestjs/platform-fastify 12.5.0"
class: DoS
relevance: low
summary: "Process crash via multipart fields parsed as JSON on the Fastify adapter"
---

# GHSA-h94v-c5rc-3pxm: Process crash via multipart fields parsed as JSON on the Fastify adapter

## What happened
The upload interceptors of @nestjs/platform-fastify/multipart accepted any amount of multipart field data sent as application/json, which is parsed into objects that are kept for the whole request. A request within the default limits could exhaust the heap and terminate the process.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/nestjs/nest/security/advisories/GHSA-h94v-c5rc-3pxm
- https://github.com/advisories/GHSA-h94v-c5rc-3pxm
