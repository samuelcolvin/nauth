---
id: GHSA-mx4m-hmpr-4w39
project: Elysia
category: js-web
published: 2026-11-24
severity: high
cvss: 7.5 (CVSS v3)
affected: elysia < 1.4.29
fixed: elysia 1.4.30
class: auth bypass
relevance: high
summary: "Bun native static routes bypass onRequest authorization and route schema validation"
---

# GHSA-mx4m-hmpr-4w39: Bun native static routes bypass onRequest authorization and route schema validation

## What happened
An unauthenticated remote attacker who can reach an affected literal route can retrieve its complete response despite an onRequest authorization check or credential schema. Depending on the application, this may expose protected configuration, feature or license data, tenant metadata, or precomputed secrets. The response-validation bypass can additionally expose values outside the route's declared response contract. It does not by itself permit modification of server-side data.

## Relevance to nauth
The trigger is an ordinary-looking request that nauth's path checks (src/path.rs) accept and forward unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-mx4m-hmpr-4w39
- https://github.com/advisories/GHSA-mx4m-hmpr-4w39
