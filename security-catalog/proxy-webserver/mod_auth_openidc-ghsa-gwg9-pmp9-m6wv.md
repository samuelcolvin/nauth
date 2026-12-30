---
id: GHSA-gwg9-pmp9-m6wv
project: mod_auth_openidc
category: proxy-webserver
published: 2026-11-01
severity: medium
cvss: 6.8
affected: "< 2.4.20.4"
fixed: "2.4.20.4"
class: auth bypass (cache key confusion)
relevance: medium
summary: "mod_auth_openidc: OAuth 2.0 RS: cached access token validation result not bound to the verifier, shared across vhosts"
---

# GHSA-gwg9-pmp9-m6wv: OAuth 2.0 RS: cached access token validation result not bound to the verifier, shared across vhosts

## What happened
The Resource Server mode cached successful token validations keyed only on the token and the crypto passphrase. Virtual hosts sharing a cache backend and passphrase but trusting different keys or introspection endpoints therefore accepted each other's cached results, so a token valid for a low-trust resource server worked on a high-trust one once presented to the first. The fix binds the cache key to the verifier and validation mode.

## Relevance to nauth
nauth has no validation cache: Auth::check in src/gateway/auth.rs reads the credential record from the store and verifies its HMAC on every request. The analogous risk is two nauth sites sharing one bucket/prefix and secret, where a session or token key issued by one would be accepted by the other; check that store paths or the secret are per site (src/store.rs, src/crypto.rs).

## References
- https://github.com/OpenIDC/mod_auth_openidc/security/advisories/GHSA-gwg9-pmp9-m6wv
