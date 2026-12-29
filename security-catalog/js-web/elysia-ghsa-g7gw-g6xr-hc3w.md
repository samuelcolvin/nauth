---
id: GHSA-g7gw-g6xr-hc3w
project: Elysia
category: js-web
published: 2026-11-24
severity: critical
cvss: 9 (CVSS v3)
affected: elysia >= 1.3.0, <= 1.4.30
fixed: elysia 1.4.31
class: RCE / code injection
relevance: low
summary: "schema property names still reach generated code unescaped via exact-mirror (RCE)"
---

# GHSA-g7gw-g6xr-hc3w: schema property names still reach generated code unescaped via exact-mirror (RCE)

## What happened
Elysia 1.3.0–1.4.30 compile a "clean" function for every validation schema with exact-mirror whenever normalize is left at its default (true). exact-mirror 0.x, which every Elysia release in that range depends on (exact-mirror: ^0.2.7 in 1.4.30), embeds schema property names into the generated JavaScript without escaping. A property name that contains no space, -, ., [, ], {, }, tab or newline is emitted as a bare identifier, so a name such as v,b:Function(atob(" "))(),v becomes valid code and runs in the server process on the first request to that route.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-g7gw-g6xr-hc3w
- https://github.com/advisories/GHSA-g7gw-g6xr-hc3w
