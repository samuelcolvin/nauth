---
id: GHSA-mqj6-p822-rq2j
project: SvelteKit
category: js-web
published: 2026-11-25
severity: low
cvss: 3.1 (CVSS v3)
affected: "@sveltejs/kit <= 3.4.0"
fixed: "@sveltejs/kit 3.4.1"
class: CSRF / cross-origin
relevance: medium
summary: "SvelteKit CSRF origin check does not cover some browser-generated requests to `+server` endpoints"
---

# GHSA-mqj6-p822-rq2j: SvelteKit CSRF origin check does not cover some browser-generated requests to `+server` endpoints

## What happened
SvelteKit's built-in CSRF protection checks the Origin header of cross-site POST, PUT, PATCH and DELETE requests whose content type a browser can send without a CORS preflight. Some browser-generated requests, such as those sent by hyperlink auditing ( ), use a content type that was not covered by this check. As a result, such requests could reach +server endpoint handlers without the origin check. The impact is low.

## Relevance to nauth
nauth's session cookie is `__Host-nauth` with `SameSite=Lax` (src/gateway/login.rs), which blocks most cross-site subresource and POST requests from carrying it, but top-level cross-site navigations still send it. nauth also refuses a cookie-authenticated request with an unsafe method, or a WebSocket upgrade, that the browser says came from another origin (`Auth::forward` in src/gateway/auth.rs), so what is left to the app is a GET that changes something.

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-mqj6-p822-rq2j
- https://github.com/advisories/GHSA-mqj6-p822-rq2j
