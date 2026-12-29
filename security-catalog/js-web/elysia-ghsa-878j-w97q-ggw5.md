---
id: GHSA-878j-w97q-ggw5
project: Elysia
category: js-web
published: 2026-11-24
severity: high
cvss: 7.5 (CVSS v3)
affected: elysia >= 1.4.17, <= 1.4.30
fixed: elysia 1.4.31
class: auth bypass
relevance: medium
summary: "BunAdapter.ws: asynchronous Standard Schema validation is bypassed for WebSocket messages"
---

# GHSA-878j-w97q-ggw5: BunAdapter.ws: asynchronous Standard Schema validation is bypassed for WebSocket messages

## What happened
Elysia invokes WebSocket message handlers with input rejected by an asynchronous Standard Schema validator. Applications that use async schema refinements for authorization or other security checks can therefore process invalid attacker-controlled messages.

## Relevance to nauth
The trigger is an ordinary-looking request that nauth's path checks (src/path.rs) accept and forward unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-878j-w97q-ggw5
- https://github.com/advisories/GHSA-878j-w97q-ggw5
