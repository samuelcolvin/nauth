---
id: GHSA-m687-p538-r5hp
project: Vikunja
category: unauthenticated-requests
published: 2026-10-09
severity: high
cvss: 7.2 CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N
affected: code.vikunja.io/api >= 2.2.0, <= 2.6.0
fixed: unknown
class: cors credentials
relevance: low
summary: "Vikunja kept http://127.0.0.1:* and http://localhost:* in cors.origins with credentials when service.publicurl was configured."
---

# GHSA-m687-p538-r5hp: Default CORS trusts every localhost port with credentials, even with a public URL set

## What happened
The default cors.origins lists every port on localhost and 127.0.0.1, and credentials are allowed. The configured public URL is appended to that list and does not replace it. A page served from any local port on the user's machine could make credentialed requests to a production instance and read the responses, including the token refresh endpoint.

Mechanism: Origin: http://localhost:<any port> on a credentialed request to the API.

## Relevance to nauth
nauth sets no `Access-Control-*` header on its own endpoints, so a page on another origin cannot read their responses, and it never reflects `Origin`. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23 with an `Origin` header on the metadata documents, the JWKS, the static files and the 401. CORS headers from the application pass through as it sent them. A preflight `OPTIONS` to a private path has no credential and gets the 401, so a browser on another origin cannot call a private path with a token unless the path is open.

## References
- https://github.com/advisories/GHSA-m687-p538-r5hp
- https://github.com/go-vikunja/vikunja/security/advisories/GHSA-m687-p538-r5hp
