---
id: GHSA-53hj-r94p-8c8f
project: Kanidm
category: identity
published: 2026-04-30
severity: low
cvss: 3.7
affected: "< 1.9.2"
fixed: ">= 1.9.3"
class: timing side channel
relevance: medium
summary: "kanidm compared OAuth2 client secrets with ordinary string equality, leaking timing information"
---

# GHSA-53hj-r94p-8c8f: Non-constant-time comparison of OAuth2 client_secret

## What happened
Kanidm's token and introspection endpoints compared the presented client_secret with the stored one using String equality, which stops at the first differing byte. In principle this gives a timing oracle on the secret. The reporter noted that recovering a 48-byte random secret over HTTPS is not practical, hence the low rating.

## Relevance to nauth
nauth stores only HMACs of credential secrets: client_secret_ok() in src/gateway/manage.rs and check() in src/gateway/auth.rs both go through verify_secret() in src/crypto.rs, which uses aws-lc-rs hmac::verify, and the PKCE comparison in src/gateway/oauth.rs uses crypto::eq (constant_time::verify_slices_are_equal). Any new secret comparison should use those helpers rather than ==. nauth has since removed service clients, client secrets, scopes and the methods of a link, and `client_secret_ok` with them.

## References
- https://github.com/kanidm/kanidm/security/advisories/GHSA-53hj-r94p-8c8f
