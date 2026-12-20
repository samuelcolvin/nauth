---
id: GHSA-7jpf-w5v7-43vw
project: Elysia
category: js-web
published: 2026-11-24
severity: critical
cvss: 9 (CVSS v3)
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: RCE / code injection
relevance: low
summary: "Code injection in `t.File` validation lets an attacker-controlled form field name run JavaScript in the Elysia server process"
---

# GHSA-7jpf-w5v7-43vw: Code injection in `t.File` validation lets an attacker-controlled form field name run JavaScript in the Elysia server process

## What happened
A client can run JavaScript inside the Elysia server process by naming a multipart form field. src/compose.ts puts that name straight into the code it generates for the handler, with no escaping. Any app that builds a body schema out of field names it was given is open to this. GHSA-gmm9-qwx3-2m3h covered the same class: code injection through unescaped schema property names and default values. Its fix, commit be31c273 in tag 1.4.30, put the key through JSON.stringify at the headers, params and query lines, and the whole body-defaults object through it.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-7jpf-w5v7-43vw
- https://github.com/advisories/GHSA-7jpf-w5v7-43vw
