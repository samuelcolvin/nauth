---
id: GHSA-98m5-m556-8684
project: mod_auth_openidc
category: proxy-webserver
published: 2026-11-01
severity: high
cvss: 7.4
affected: "< 2.4.20.4"
fixed: "2.4.20.4"
class: auth bypass
relevance: medium
summary: "mod_auth_openidc: Authentication bypass via user recycling in sub-requests and internal redirects"
---

# GHSA-98m5-m556-8684: Authentication bypass via user recycling in sub-requests and internal redirects

## What happened
For sub-requests and internal redirects, the authentication hook copied r->user from the parent or previous request and returned OK without checking the target location. That path only ran when the target's configuration differed, i.e. exactly when re-authentication was needed, and the copied user could even be the empty anonymous user set under OIDCUnAuthAction pass. An anonymous client could read protected files through DirectoryIndex or overwrite them with WebDAV COPY/MOVE.

## Relevance to nauth
nauth has no sub-requests or internal redirects: Auth::proxy in src/gateway/auth.rs authenticates each request on its own and decides public vs protected from the request path (config.is_public). The related checks are that a public-path forward never carries an identity (it passes jwt None) and that long-lived WebSocket/SSE streams re-check the credential (the recheck closure in Auth::forward).

## References
- https://github.com/OpenIDC/mod_auth_openidc/security/advisories/GHSA-98m5-m556-8684
