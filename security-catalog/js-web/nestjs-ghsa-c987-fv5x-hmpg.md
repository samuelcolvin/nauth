---
id: GHSA-c987-fv5x-hmpg
project: NestJS
category: js-web
published: 2026-11-12
severity: high
cvss: unknown
affected: "@nestjs/platform-fastify >= 12.0.0, < 12.1.3; @nestjs/platform-fastify < 11.2.8"
fixed: "@nestjs/platform-fastify 12.1.3; @nestjs/platform-fastify 11.2.8"
class: auth bypass
relevance: high
summary: "Path-scoped middleware bypass on Fastify via an empty route parameter"
---

# GHSA-c987-fv5x-hmpg: Path-scoped middleware bypass on Fastify via an empty route parameter

## What happened
On the Fastify adapter, a request that left a route parameter empty could reach the route handler, with an empty parameter value, without running the Nest middleware bound to that route through MiddlewareConsumer.forRoutes(...). Applications that enforce authentication or authorization in middleware could run the protected handler with those checks skipped.

## Relevance to nauth
nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/nestjs/nest/security/advisories/GHSA-c987-fv5x-hmpg
- https://github.com/advisories/GHSA-c987-fv5x-hmpg
