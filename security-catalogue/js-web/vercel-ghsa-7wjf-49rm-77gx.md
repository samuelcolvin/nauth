---
id: GHSA-7wjf-49rm-77gx
project: Vercel
category: js-web
published: 2026-08-28
severity: high
cvss: unknown
affected: "@vercel/react-router >= 1.0.1, <= 1.3.3"
fixed: "@vercel/react-router 1.3.4"
class: authentication / authorization logic
relevance: low
summary: "Arbitrary Vercel KV key read, overwrite, and delete via forged session cookie in @vercel/react-router"
---

# GHSA-7wjf-49rm-77gx: Arbitrary Vercel KV key read, overwrite, and delete via forged session cookie in @vercel/react-router

## What happened
@vercel/react-router versions 1.0.1 through 1.3.3 did not validate the session identifier taken from the request cookie before using it as a Vercel KV key. createKvSessionStorage() mints identifiers as ${prefix}:${crypto.randomUUID()}, but nothing enforced that shape on values arriving from a request. Cookie signing in React Router is opt-in: createCookie() defaults to secrets: []. An unsigned cookie's value is decoded with JSON.parse, so the identifier is fully attacker-controlled and need not even be a string.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/vercel/vercel/security/advisories/GHSA-7wjf-49rm-77gx
- https://github.com/advisories/GHSA-7wjf-49rm-77gx
