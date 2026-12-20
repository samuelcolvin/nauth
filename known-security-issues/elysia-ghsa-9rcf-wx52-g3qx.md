---
id: GHSA-9rcf-wx52-g3qx
project: Elysia
category: js-web
published: 2026-11-24
severity: high
cvss: 8.1 (CVSS v3)
affected: elysia >= 1.1.0, <= 1.4.30
fixed: elysia 1.4.31
class: other
relevance: low
summary: "JIT TypeBox Boolean cookie transform is not written back to the CookieJar"
---

# GHSA-9rcf-wx52-g3qx: JIT TypeBox Boolean cookie transform is not written back to the CookieJar

## What happened
With JIT mode enabled, a TypeBox Boolean cookie can remain the string 'false' in the handler-visible cookie jar after validation. Because non-empty strings are truthy in JavaScript, an application that uses this value as its only authorization check may grant access to a protected route.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-9rcf-wx52-g3qx
- https://github.com/advisories/GHSA-9rcf-wx52-g3qx
