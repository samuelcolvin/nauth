---
id: GHSA-gmm9-qwx3-2m3h
project: Elysia
category: js-web
published: 2026-09-01
severity: critical
cvss: 9 (CVSS v3)
affected: elysia <= 1.4.29
fixed: elysia 1.4.30
class: RCE / code injection
relevance: low
summary: "Remote Code Execution via Unescaped Schema Defaults and Property Names"
---

# GHSA-gmm9-qwx3-2m3h: Remote Code Execution via Unescaped Schema Defaults and Property Names

## What happened
Elysia compiles each route handler into a JavaScript source string that is executed with new Function(). The property names and string default values taken from validation schemas are embedded into this generated source without any escaping, so any JavaScript they contain becomes part of the compiled handler and runs in the server process. This is exploitable whenever an application builds a schema from attacker-controlled data — for example the field names or default values of a user-defined form, or a schema loaded from configuration or a database. In the demonstrated form-builder scenario, the injection is reachable by an unauthenticated remote client.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-gmm9-qwx3-2m3h
- https://github.com/advisories/GHSA-gmm9-qwx3-2m3h
