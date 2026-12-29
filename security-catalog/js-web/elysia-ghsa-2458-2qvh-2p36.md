---
id: GHSA-2458-2qvh-2p36
project: Elysia
category: js-web
published: 2026-11-24
severity: medium
cvss: 4.3 (CVSS v3)
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: header / response injection
relevance: low
summary: "SSE frame injection via unsanitized newlines in sse() payload"
---

# GHSA-2458-2qvh-2p36: SSE frame injection via unsanitized newlines in sse() payload

## What happened
Elysia's sse() helper emits id, event, and string data raw into the event stream. Attacker newline bytes forge frames in other users' streams.

## Relevance to nauth
nauth streams responses such as SSE through unchanged; it neither adds nor removes this injection risk, which lives in how the app builds event fields.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-2458-2qvh-2p36
- https://github.com/advisories/GHSA-2458-2qvh-2p36
