---
id: GHSA-8vc2-jrm4-835w
project: envoy
category: proxy-webserver
published: 2026-10-06
severity: high
cvss: 7.5
affected: >= 1.16.0, <1.40.0
fixed: 1.36.12 1.37.8 1.38.6 1.39.3
class: DoS (null dereference)
relevance: medium
summary: "Unauthenticated remote crash (null pointer dereference) in the OAuth2 HTTP filter via a path-less CONNECT request"
---

# GHSA-8vc2-jrm4-835w: Unauthenticated crash in the OAuth2 filter via a path-less CONNECT request

## What happened
The OAuth2 filter read the :path pseudo-header guarded only by a debug ASSERT, so in release builds a CONNECT request in authority form (or its HTTP/2 equivalent) dereferenced a null pointer. Any unauthenticated client reaching a listener with the OAuth2 filter could crash the entire proxy with one request and keep it down by repeating it. A second copy of the bug sat on the redirect-to-authorization-server path.

## Relevance to nauth
nauth plays the same role (an auth gate that redirects to an IdP, auth::redirect_to_login building next from path_and_query). server::route calls path::check before any auth or login code, and a CONNECT authority-form target has no leading / so it gets a 400; confirm with a test that CONNECT never reaches auth.rs or login.rs.

## References
- https://github.com/envoyproxy/envoy/security/advisories/GHSA-8vc2-jrm4-835w
- https://github.com/advisories/GHSA-8vc2-jrm4-835w
