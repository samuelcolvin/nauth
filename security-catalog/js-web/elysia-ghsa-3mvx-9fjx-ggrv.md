---
id: GHSA-3mvx-9fjx-ggrv
project: Elysia
category: js-web
published: 2026-11-24
severity: medium
cvss: 6.9 (CVSS v4)
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: other
relevance: low
summary: "Dynamic signed BooleanString cookie type confusion can invert authorization decisions"
---

# GHSA-3mvx-9fjx-ggrv: Dynamic signed BooleanString cookie type confusion can invert authorization decisions

## What happened
Elysia documents that a cookie schema parses request cookies into the handler's declared types, and that t.BooleanString() turns a string into a boolean. In Elysia 1.4.30 with aot: false, a validly signed t.BooleanString() cookie holding false reaches the handler as the non-empty string "false". An application that branches on that declared boolean takes the truthy path and turns a deny into an allow. The client needs only its own server-issued false cookie.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-3mvx-9fjx-ggrv
- https://github.com/advisories/GHSA-3mvx-9fjx-ggrv
