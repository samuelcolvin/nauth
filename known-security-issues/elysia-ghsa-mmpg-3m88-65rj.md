---
id: GHSA-mmpg-3m88-65rj
project: Elysia
category: js-web
published: 2026-11-24
severity: critical
cvss: unknown
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: RCE / code injection
relevance: low
summary: "Remote Code Execution via unescaped route path in the static-route switch dispatcher (composeGeneralHandler)"
---

# GHSA-mmpg-3m88-65rj: Remote Code Execution via unescaped route path in the static-route switch dispatcher (composeGeneralHandler)

## What happened
composeGeneralHandler in src/compose.ts compiles all statically-registered routes into a single switch(p){...} dispatch table, embedding each route's raw path string directly into the generated source with no escaping: This switchMap is passed to Function() and compiled/executed for every request routed through the general/fallback handler (used by app.handle(), i.e. the web-standard adapter for Node.js and Cloudflare Workers, and also reachable as a fallback path when running natively on Bun).

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-mmpg-3m88-65rj
- https://github.com/advisories/GHSA-mmpg-3m88-65rj
