---
id: GHSA-7f78-4837-6rc4
project: Elysia
category: js-web
published: 2026-11-24
severity: critical
cvss: 9.1 (CVSS v4)
affected: elysia = 1.4.30
fixed: elysia 1.4.31
class: auth bypass
relevance: medium
summary: "WebSocket validation auth bypass for asynchronous Standard Schema validators"
---

# GHSA-7f78-4837-6rc4: WebSocket validation auth bypass for asynchronous Standard Schema validators

## What happened
WebSocket validation reads the result of a Standard Schema validator synchronously: The Standard Schema contract allows validate to return either a result object or a Promise of a result object. When an application uses an asynchronous Standard Schema validator (for example, Zod with an async refine, Valibot with checkAsync, or any validator that performs I/O), the expression returns undefined instead of an issues list. Elysia interprets that as "valid". As a result, in Elysia 1.4.17 through 1.4.30: Incoming: a WebSocket message that fails validation is still delivered to the route's message handler.

## Relevance to nauth
The trigger is an ordinary-looking request that nauth's path checks (src/path.rs) accept and forward unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-7f78-4837-6rc4
- https://github.com/advisories/GHSA-7f78-4837-6rc4
