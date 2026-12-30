---
id: GHSA-pcqx-8jx6-68x4
project: authentik
category: identity
published: 2026-11-25
severity: high
cvss: 7.5
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: DoS
relevance: low
summary: "authentik inflated SAML messages from any client without a size limit, so small requests could exhaust server memory."
---

# GHSA-pcqx-8jx6-68x4: Unbounded decompression of SAML messages

## What happened
SAML messages arrive DEFLATE-compressed, and authentik decompressed them without bounding the output. A short burst of small, highly compressed requests could exhaust memory, regardless of whether SAML was in use.

## Relevance to nauth
nauth does no SAML and no request decompression; pre-auth endpoints that read bodies (src/gateway/oauth.rs register and token, src/gateway/login.rs callback) take Bytes via axum, limited to 64 KiB by `endpoints::BODY_LIMIT`. Low relevance, but confirm no DefaultBodyLimit::disable is added and that reqwest responses from providers (src/gateway/login.rs exchange, JWKS fetch) are size-bounded.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-pcqx-8jx6-68x4
