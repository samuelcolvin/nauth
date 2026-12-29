---
id: GHSA-ghvf-2m42-wm6j
project: Elysia
category: js-web
published: 2026-11-24
severity: medium
cvss: unknown
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: auth bypass
relevance: medium
summary: "Signed-Cookie HMAC Verification Silently Falls Back to Non-Constant-Time Comparison Outside Node/Bun"
---

# GHSA-ghvf-2m42-wm6j: Signed-Cookie HMAC Verification Silently Falls Back to Non-Constant-Time Comparison Outside Node/Bun

## What happened
Type: CWE-208. Integrity bypass of the cookie-signing feature Auth required: No User interaction: None Consequence: depends on what the application stores in the signed cookie. Can range from low-impact to full authentication/authorization bypass if a signed session/auth cookie is forged this way. Confidentiality/Availability unaffected.

## Relevance to nauth
The trigger is an ordinary-looking request that nauth's path checks (src/path.rs) accept and forward unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-ghvf-2m42-wm6j
- https://github.com/advisories/GHSA-ghvf-2m42-wm6j
