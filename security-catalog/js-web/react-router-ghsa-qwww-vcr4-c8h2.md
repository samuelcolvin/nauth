---
id: GHSA-qwww-vcr4-c8h2
project: React Router / Remix
category: js-web
published: 2026-07-24
severity: high
cvss: 7.1 (CVSS v4)
affected: react-router >= 7.12.0, < 7.18.2; react-router >= 8.0.0, < 8.3.0
fixed: react-router 7.18.2; react-router 8.3.0
class: CSRF / cross-origin
relevance: medium
summary: "React Router: RSC Mode CSRF Bypass Allows Action Execution Before 400 Response"
---

# GHSA-qwww-vcr4-c8h2: React Router: RSC Mode CSRF Bypass Allows Action Execution Before 400 Response

## What happened
This is a follow up to CVE-2026-22030 to address related CSRF flows in unstable RSC code paths. > [!NOTE] > This only affects your application if you are using the unstable RSC APIs

## Relevance to nauth
nauth's session cookie is `__Host-nauth` with `SameSite=Lax` (src/gateway/login.rs), which blocks most cross-site subresource and POST requests from carrying it, but top-level cross-site navigations still send it. nauth also refuses a cookie-authenticated request with an unsafe method, or a WebSocket upgrade, that the browser says came from another origin (`Auth::forward` in src/gateway/auth.rs), so what is left to the app is a GET that changes something.

## References
- https://github.com/advisories/GHSA-qwww-vcr4-c8h2
- https://github.com/remix-run/react-router/security/advisories/GHSA-qwww-vcr4-c8h2
- https://github.com/remix-run/react-router/commit/7a71c728ad116bd78699a258b2014ce9585729f5
- https://github.com/remix-run/react-router/blob/main/CHANGELOG.md#v830
- https://github.com/remix-run/react-router/releases/tag/react-router@8.3.0
- http://github.com/remix-run/react-router/pull/15311
- https://github.com/remix-run/react-router/pull/15353
- https://github.com/remix-run/react-router/commit/8ebd5df9932854547963e3255c8454e62430e05d
