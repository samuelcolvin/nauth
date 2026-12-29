---
id: GHSA-3xqr-x7wh-2j94
project: Elysia
category: js-web
published: 2026-11-24
severity: medium
cvss: unknown
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: header / response injection
relevance: medium
summary: "Cookie config of a mounted plugin is dropped, so its signed cookies are no longer verified and lose HttpOnly/Secure"
---

# GHSA-3xqr-x7wh-2j94: Cookie config of a mounted plugin is dropped, so its signed cookies are no longer verified and lose HttpOnly/Secure

## What happened
The cookie option passed to the Elysia constructor only takes effect on the instance that ends up handling the request. When an instance with its own cookie config is mounted with .use(), its routes are composed against the parent's config and the plugin's config is silently ignored. For a plugin that declares secrets + sign, this means: cookies it sets are written unsigned, and cookies it reads are not verified: an unsigned, client-chosen value reaches the handler as if it had passed the signature check. httpOnly, secure, sameSite, path, domain and the other attributes of the plugin's config are dropped the same way.

## Relevance to nauth
nauth streams responses such as SSE through unchanged; it neither adds nor removes this injection risk, which lives in how the app builds event fields.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-3xqr-x7wh-2j94
- https://github.com/advisories/GHSA-3xqr-x7wh-2j94
