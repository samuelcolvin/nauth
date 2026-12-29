---
id: GHSA-2p5p-r4r9-f9jm
project: Elysia
category: js-web
published: 2026-11-24
severity: high
cvss: unknown
affected: elysia < 1.4.30
fixed: elysia 1.4.30
class: auth bypass
relevance: medium
summary: "Dynamic mode fails open for Standard Schema validation results"
---

# GHSA-2p5p-r4r9-f9jm: Dynamic mode fails open for Standard Schema validation results

## What happened
In new Elysia({ aot: false }), request and response validation checks compare validator output only to boolean false. Standard Schema validators such as Zod and Valibot return a success object, a failure object containing issues, or a Promise rather than boolean false. Invalid attacker-controlled input therefore bypasses the 422 branch and reaches the application handler. This was reproduced against Elysia commit 89088df74b2fc0bbb01df34c6a0f78d1d1e3e974 (1.4.29).

## Relevance to nauth
The trigger is an ordinary-looking request that nauth's path checks (src/path.rs) accept and forward unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-2p5p-r4r9-f9jm
- https://github.com/advisories/GHSA-2p5p-r4r9-f9jm
