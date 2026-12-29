---
id: GHSA-mmpm-xfx6-v8p7
project: Elysia
category: js-web
published: 2026-11-24
severity: low
cvss: unknown
affected: elysia >= 0.5.0-beta.3, <= 1.4.30
fixed: elysia 1.4.31
class: auth bypass
relevance: high
summary: "Unauthenticated request-data prototype hijack in compiled route handlers (context forging + schema validation bypass)"
---

# GHSA-mmpm-xfx6-v8p7: Unauthenticated request-data prototype hijack in compiled route handlers (context forging + schema validation bypass)

## What happened
Elysia compiles each route into JavaScript source strings and runs them with Function(...). Two sites in that generated code merge request-derived data into Elysia objects using Object.assign: src/compose.ts:1219 (Object.assign(c, transformed)) and src/compose.ts:1433 (c.body = Object.assign( , c.body)). Object.assign performs [[Set]]. JSON.parse creates an own enumerable proto data property when parsing {"proto":{...}}.

## Relevance to nauth
nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-mmpm-xfx6-v8p7
- https://github.com/advisories/GHSA-mmpm-xfx6-v8p7
