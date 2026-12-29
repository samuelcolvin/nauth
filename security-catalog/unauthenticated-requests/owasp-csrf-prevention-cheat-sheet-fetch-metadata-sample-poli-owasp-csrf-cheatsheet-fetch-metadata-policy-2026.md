---
id: owasp-csrf-cheatsheet-fetch-metadata-policy-2026
project: OWASP CSRF Prevention Cheat Sheet (Fetch Metadata sample policy)
category: unauthenticated-requests
published: 2026-12-29
severity: unknown
cvss: unknown
affected: sample policy at commit b6f92c7b16e6ed56c9ea3c337bd9e686e1161042
fixed: unknown
class: fetch metadata misread
relevance: high
summary: "The cheat sheet's sensitive-endpoint list is an exact path match and applies only to cross-site, so /User/Profile and sibling subdomains pass."
---

# Published Fetch Metadata policy for sensitive GET endpoints bypassed by path case, trailing slash and same-site

## What happened
Step 1.2 of the sample policy blocks cross-site requests to a list of endpoints that change state on GET, using an exact string comparison on the path. Express's router ignores letter case and a trailing slash by default, so /User/Profile and /user/profile/ run the same handler but are not in the list, and the later navigation rule allows them. The list is consulted only for Sec-Fetch-Site: cross-site, so a same-site GET from a sibling subdomain is allowed even with trustSameSite false. The reporter reproduced it with Express 5.3.0 and 4.22.3 in Chromium 159.

Mechanism: Cross-site link to /User/Profile?email=... or /user/profile/?email=..., or a link to /user/profile from a sibling subdomain (Sec-Fetch-Site: same-site).

## Relevance to nauth
nauth reads fetch metadata in two places, checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23. `auth::is_navigation` sends a request with no credential to the login page only for a `GET` whose first `Sec-Fetch-Mode` is exactly `navigate` and whose first `Sec-Fetch-Dest` is exactly `document`; any other value, another letter case, an `iframe` or a missing header gets the plain text 401. That choice is between two refusals, so a client that forges the headers gains nothing. For a request signed in by the session cookie with a method other than `GET`, `HEAD` and `OPTIONS`, or a WebSocket upgrade, `Sec-Fetch-Site` must be exactly `same-origin`: `same-site`, `cross-site` and `none` get a 403, and `Sec-Fetch-Mode` is not consulted. Open: a cross-site `GET` navigation carries the `SameSite=Lax` cookie and is forwarded, so an application that changes state on `GET` is not protected by nauth.

## References
- https://github.com/OWASP/CheatSheetSeries/issues/3426
