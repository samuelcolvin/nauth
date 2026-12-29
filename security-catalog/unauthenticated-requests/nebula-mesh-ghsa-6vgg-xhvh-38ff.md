---
id: GHSA-6vgg-xhvh-38ff
project: nebula-mesh
category: unauthenticated-requests
published: 2026-06-12
severity: low
cvss: 2.3 CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N
affected: github.com/juev/nebula-mesh <= 0.3.1
fixed: "0.3.2"
class: cached refusal or redirect
relevance: high
summary: "The mobile-bundle API returns a private key without no-store, so a proxy, CDN or browser cache may keep it."
---

# GHSA-6vgg-xhvh-38ff: API response carrying a new private key lacks Cache-Control: no-store

## What happened
The API handler for a mobile bundle sets only Content-Type, while the web UI handler for the same data sets no-store and nosniff. The response contains a newly made X25519 private key. An intermediary that caches 200 responses keeps the key for its TTL.

Mechanism: A response with no Cache-Control: no-store on POST /api/v1/hosts/{id}/mobile-bundle.

## Relevance to nauth
nauth's 401, its 302 to the login page, its 400s and its HTML pages all have `Cache-Control: no-store`, so a shared cache cannot serve a refusal or a login redirect to someone else. A response that clears a stale session cookie gets `no-store` too, on an open path as well, so the `Set-Cookie` is not stored with it. Checked on a running nauth on the `unauthorized-text` branch (pull request 36) at commit 4390f23. The metadata documents and the JWKS are `public, max-age=300` and the same for everyone. Open: a response forwarded for a signed-in person gets `Cache-Control: private` only when the application set no `Cache-Control`; `known-security-issues.md` lists that. A cache or filter in front of nauth that removes `no-store` is outside nauth.

## References
- https://github.com/advisories/GHSA-6vgg-xhvh-38ff
- https://github.com/juev/nebula-mesh/security/advisories/GHSA-6vgg-xhvh-38ff
- https://github.com/forgekeep/nebula-mesh/commit/c13d5b2c013b4b323bc0c87a6ecc6afba6384ee5
