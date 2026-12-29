---
id: GHSA-9c5c-9qcx-q35q
project: NestJS
category: js-web
published: 2026-09-30
severity: high
cvss: 7.4 (CVSS v3)
affected: "@nestjs/platform-fastify < 11.2.4; @nestjs/platform-fastify >= 12.0.0, < 12.0.2"
fixed: "@nestjs/platform-fastify 11.2.4; @nestjs/platform-fastify 12.0.2"
class: auth bypass
relevance: high
summary: "@nestjs/platform-fastify: Path-scoped middleware bypass via absolute-form request targets"
---

# GHSA-9c5c-9qcx-q35q: @nestjs/platform-fastify: Path-scoped middleware bypass via absolute-form request targets

## What happened
On the Fastify adapter, an HTTP request that uses an absolute-form request target (GET http://host/path HTTP/1.1 instead of GET /path HTTP/1.1) reaches the route handler without running the path-scoped Nest middleware bound to that route. Applications that enforce authentication or authorization in middleware execute the protected handler with those checks skipped.

## Relevance to nauth
nauth answers 400 to any request whose Host or `:authority` is not `site.host` (src/server.rs `route`) and sets `X-Forwarded-Host`/`X-Forwarded-Proto` from config, which removes Host-header-driven variants before they reach the app. nauth forwards only the checked path and query it built itself (src/server.rs `forward`), so an absolute-form request target from the client does not reach the upstream as such. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/advisories/GHSA-9c5c-9qcx-q35q
- https://github.com/fastify/middie/security/advisories/GHSA-hx87-8wv7-pjv8
- https://github.com/nestjs/nest/security/advisories/GHSA-9c5c-9qcx-q35q
- https://github.com/nestjs/nest/pull/17737
- https://github.com/nestjs/nest/commit/5226fe084cf64b357de436f154bc89f2d319b621
- https://github.com/nestjs/nest/commit/dda252090ecb65009d9ff366444303796fc44fd7
- https://github.com/nestjs/nest/releases/tag/v11.2.4
- https://github.com/nestjs/nest/releases/tag/v12.0.2
