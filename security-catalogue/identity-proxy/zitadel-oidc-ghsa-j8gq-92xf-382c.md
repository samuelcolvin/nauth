---
id: GHSA-j8gq-92xf-382c
project: Zitadel OIDC library (zitadel/oidc)
category: identity-proxy
published: 2026-08-24
severity: medium
cvss: 6.5
affected: "<v3.47"
fixed: v3.47.0
class: token forgery (unauthenticated encryption)
relevance: medium
summary: "Authentication bypass due to cryptographic flaw"
---

# GHSA-j8gq-92xf-382c: Authentication bypass due to cryptographic flaw

## What happened
The zitadel/oidc Go library encrypted opaque access tokens without authentication, so a token holder could alter the ciphertext to decrypt to a different subject. Applications validating tokens via introspection could be fooled into accepting a forged user ID. v3.47.0 adds signing of opaque tokens.

## Relevance to nauth
nauth's opaque tokens carry no user data: they are random id.secret pairs (keys::Key::generate) looked up by id with the secret checked by HMAC (src/crypto.rs), and user_id comes from the stored record. Sealed cookies use an AEAD (aws-lc-rs) via secrets.encrypt, which rejects tampering. No counterpart.

## References
- https://github.com/zitadel/oidc/security/advisories/GHSA-j8gq-92xf-382c
- https://github.com/zitadel/oidc/releases/tag/v3.47.0
- https://github.com/zitadel/zitadel/issues/11315
