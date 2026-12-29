---
id: GHSA-wfrv-2qh2-qjg3
project: Elysia
category: js-web
published: 2026-11-24
severity: high
cvss: 8.1 (CVSS v3)
affected: elysia = 1.4.30
fixed: elysia 1.4.31
class: RCE / code injection
relevance: low
summary: "route-path template injection is code execution"
---

# GHSA-wfrv-2qh2-qjg3: route-path template injection is code execution

## What happened
Elysia compiles a route handler that reads route into a generated function containing c.route=\${path}\. The route path is inserted into that template literal without escaping. A path containing ${...} executes arbitrary JavaScript when the route is compiled. A handler that does not read route does not trigger the inserted statement.

## Relevance to nauth
nauth cannot filter request bodies, so a pre-auth RCE in the app is reduced to an authenticated one behind nauth (or stays pre-auth on the `open:` paths of `site.access`); patching the upstream remains essential.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-wfrv-2qh2-qjg3
- https://github.com/advisories/GHSA-wfrv-2qh2-qjg3
