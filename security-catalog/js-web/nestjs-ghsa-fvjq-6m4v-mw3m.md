---
id: GHSA-fvjq-6m4v-mw3m
project: NestJS
category: js-web
published: 2026-11-12
severity: high
cvss: unknown
affected: "@nestjs/platform-fastify >= 12.0.0, < 12.4.1; @nestjs/platform-fastify < 11.2.9"
fixed: "@nestjs/platform-fastify 12.4.1; @nestjs/platform-fastify 11.2.9"
class: auth bypass
relevance: high
summary: "Path-scoped middleware bypass on Fastify via absolute-form request targets with a query before the path"
---

# GHSA-fvjq-6m4v-mw3m: Path-scoped middleware bypass on Fastify via absolute-form request targets with a query before the path

## What happened
On the Fastify adapter, a request whose absolute-form request target places a query string between the authority and the path could reach a route handler without running the path-scoped Nest middleware bound to that route. Applications that enforce authentication or authorization in middleware could run the protected handler with those checks skipped. This completes the fix for GHSA-9c5c-9qcx-q35q.

## Relevance to nauth
nauth forwards only the checked path and query it built itself (src/server.rs `forward`), so an absolute-form request target from the client does not reach the upstream as such. nauth does not strip framework-internal request headers (only hop-by-hop, `Authorization`, `Nauth-Jwt-Assertion`, `traceparent`/`tracestate`, forwarding headers and its own cookies, see src/headers.rs `to_upstream`), so a header-based trigger passes through it unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/nestjs/nest/security/advisories/GHSA-fvjq-6m4v-mw3m
- https://github.com/advisories/GHSA-fvjq-6m4v-mw3m
