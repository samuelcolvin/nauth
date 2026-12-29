---
id: GHSA-252c-qmvj-75c9
project: Pocket ID
category: unauthenticated-requests
published: 2026-08-07
severity: high
cvss: unknown
affected: github.com/pocket-id/pocket-id/backend <= v2.12.0
fixed: v2.13.0
class: csrf method or content type
relevance: medium
summary: "Pocket ID set cookies without SameSite, had no Origin or Fetch Metadata check, and decoded text/plain form posts as JSON."
---

# GHSA-252c-qmvj-75c9: Cookies without SameSite, no Origin or Sec-Fetch-Site check, and a JSON binder that ignores Content-Type

## What happened
Authentication cookies were issued with no explicit SameSite attribute, and the route chain had no CSRF token and no Origin or Sec-Fetch-Site validation. JSON endpoints used Gin's JSON binder directly, which decodes the body without checking the media type. A cross-site form with enctype text/plain could post a JSON-shaped body to POST /api/users and create a user with isAdmin true in an administrator's session, where the browser sends the cookie.

Mechanism: <form enctype="text/plain" method="POST" action="https://id.example/api/users"> whose single field forms a JSON body with "isAdmin": true.

## Relevance to nauth
nauth's cross-origin check for cookie requests is by method alone: every method except `GET`, `HEAD` and `OPTIONS` is checked, whatever the content type, and nauth removes the method override headers before forwarding, so a `POST` cannot become a `DELETE` after the check. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23: an unknown method and a lower-case `get` count as unsafe. Open: `GET`, `HEAD` and `OPTIONS` are forwarded without the check, and a `_method` field in a form body or query is the application's to refuse. An application that changes state on `GET` can be driven by a cross-site link while the person is signed in.

## References
- https://github.com/pocket-id/pocket-id/security/advisories/GHSA-252c-qmvj-75c9
