---
id: GHSA-7cq8-3jwj-3pcf
project: Linkerd
category: acme-tls
published: 2026-09-28
severity: high
cvss: 7.3
affected: linkerd2 before commit 2946a07088e1; Buoyant Enterprise 2.18.0 to < 2.18.14, 2.19.0 to < 2.19.11, 2.20.0 to < 2.20.3
fixed: commit 2946a07088e1; enterprise 2.18.14, 2.19.11, 2.20.3
class: case-sensitive host matching
relevance: high
summary: "HTTP route hostname matching is case-sensitive at runtime, so a mixed-case Host header misses a hostname-specific route and its authorization policy."
---

# GHSA-7cq8-3jwj-3pcf: HTTP route hostname matching is case-sensitive at runtime, so a mixed-case Host header misses a hostname-specific route and its authorization policy.

## What happened
A request with a mixed-case Host header does not match a hostname-specific HTTPRoute and falls through to a broader route that has a weaker AuthorizationPolicy. The proof of concept attaches two routes to one default-deny Server and reaches the restricted backend by changing the case of the host. Host names are case-insensitive, so the proxy and the application disagree about which host was requested.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `server::https_location` builds the redirect of the plain HTTP listener from `site.url` in the configuration and the request's path and query; the `Host` header and `X-Forwarded-*` are not read. The property `plain_http_redirect_stays_on_the_site` in tests/properties.rs and the unit test `https_locations` check that no target leaves the site, and the redirect has `Cache-Control: no-store`. Still open, in known-security-issues.md: the request was already sent in the clear, and nauth sends no `Strict-Transport-Security` header.

## References
- https://github.com/linkerd/linkerd2/security/advisories/GHSA-7cq8-3jwj-3pcf
