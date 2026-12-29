---
id: GHSA-99h3-78f3-ggfr
project: Elysia
category: js-web
published: 2026-11-24
severity: medium
cvss: unknown
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: DoS
relevance: medium
summary: "Deeply nested JSON body makes ValidationError's JSON.stringify block the event loop (unauthenticated DoS)"
---

# GHSA-99h3-78f3-ggfr: Deeply nested JSON body makes ValidationError's JSON.stringify block the event loop (unauthenticated DoS)

## What happened
When a request body fails validation against a Standard Schema validator (Zod in our case), the ValidationError constructor calls JSON.stringify on the rejected value (found: value). A small, syntactically valid JSON body nested tens of thousands of levels deep ([[[[…]]]]) is parsed quickly by Bun, but stringifying it is expensive and overflows the stack. Each such request blocks the event loop for about 200–400 ms in production mode, and for 1.5 s or more in development, where the message is pretty-printed with null, 2. Some depths surface as a 500 (RangeError: Maximum call stack size exceeded or Out of memory) instead of a 422.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-99h3-78f3-ggfr
- https://github.com/advisories/GHSA-99h3-78f3-ggfr
