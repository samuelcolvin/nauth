---
id: GHSA-qg25-9j46-q7p4
project: tornado
category: python-web
published: 2026-12-02
severity: medium
cvss: 6.8
affected: "<=6.6.1"
fixed: "6.6.2"
class: host header injection / OAuth callback hijack
relevance: medium
summary: "OAuth 1.0a login can be hijacked through a relative callback_uri and a forged Host header"
---

# GHSA-qg25-9j46-q7p4: OAuth 1.0a login can be hijacked through a relative callback_uri and a forged Host header

## What happened
OAuthMixin and TwitterMixin turned a relative callback_uri into an absolute URL using the request Host header and signed it into the OAuth 1.0a request token, so an attacker could start a login with a forged Host and receive the victim's verifier.

## Relevance to nauth
nauth refuses any request whose authority does not equal the configured site host (src/server.rs requested_host check) and sets Host to that value before forwarding (src/gateway/proxy.rs), so a forged Host cannot reach the upstream through nauth. nauth builds its own OAuth/OIDC redirect URIs from the configured site, not the request.

## References
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-qg25-9j46-q7p4
