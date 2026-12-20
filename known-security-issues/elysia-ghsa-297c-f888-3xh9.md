---
id: GHSA-297c-f888-3xh9
project: Elysia
category: js-web
published: 2026-11-24
severity: medium
cvss: 6.5 (CVSS v3)
affected: elysia >= 1.3.4, <= 1.4.30
fixed: elysia 1.4.31
class: header / response injection
relevance: low
summary: "SSE event injection through unsanitized data and control fields in `sse()`"
---

# GHSA-297c-f888-3xh9: SSE event injection through unsanitized data and control fields in `sse()`

## What happened
Elysia's core sse() helper inserts string data, event, id, and retry values directly into Server-Sent Events frames without safely handling CR/LF characters. An attacker-controlled string passed as normal SSE data can terminate the intended event and inject arbitrary additional events that standards-compatible clients accept. I confirmed this against the unmodified npm package elysia@1.4.30.

## Relevance to nauth
nauth streams responses such as SSE through unchanged; it neither adds nor removes this injection risk, which lives in how the app builds event fields.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-297c-f888-3xh9
- https://github.com/advisories/GHSA-297c-f888-3xh9
