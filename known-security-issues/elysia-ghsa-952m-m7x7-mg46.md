---
id: GHSA-952m-m7x7-mg46
project: Elysia
category: js-web
published: 2026-11-24
severity: critical
cvss: 9 (CVSS v3)
affected: elysia >= 1.4.0, <= 1.4.30
fixed: elysia 1.4.31
class: RCE / code injection
relevance: low
summary: "Unauthenticated RCE via t.File schema property-name codegen"
---

# GHSA-952m-m7x7-mg46: Unauthenticated RCE via t.File schema property-name codegen

## What happened
Elysia 1.4.30 still interpolates attacker-controlled t.File schema property names into generated JavaScript without escaping. An application that builds a t.File schema from user input can be exploited by an unauthenticated client to execute arbitrary code in the Elysia server process. This is a sibling sink not covered by the fix for GHSA-gmm9-qwx3-2m3h

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-952m-m7x7-mg46
- https://github.com/advisories/GHSA-952m-m7x7-mg46
