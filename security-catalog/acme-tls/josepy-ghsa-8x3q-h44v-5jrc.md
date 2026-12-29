---
id: GHSA-8x3q-h44v-5jrc
project: josepy (JOSE library used by certbot and the python acme library)
category: acme-tls
published: 2026-12-15
severity: high
cvss: 7.5
affected: josepy >= 1.0.0, <= 2.3.0
fixed: josepy 2.4.0 (certbot and acme 5.12.0 use it)
class: signature verification bypass
relevance: low
summary: "JWS.verify(key) returned True for a JWS that contained no signatures."
---

# GHSA-8x3q-h44v-5jrc: JWS.verify(key) returned True for a JWS that contained no signatures.

## What happened
JWS.verify was implemented as all(sig.verify(payload, key) for sig in self.signatures), and Python's all() is True for an empty sequence. JWS.from_json accepted a signatures array with no entries, so a sender without the key could have any payload reported as valid, contrary to RFC 7515 section 5.2. The Certbot 5.12.0 changelog says most Certbot users are unaffected and that users of acme who parse untrusted input, such as ACME servers, should update.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `instant-acme` signs nauth's requests with aws-lc-rs, and nauth verifies no JWS from the authority. Key authorizations include the account key's thumbprint, as RFC 8555 requires.

## References
- https://github.com/certbot/josepy/security/advisories/GHSA-8x3q-h44v-5jrc
- https://github.com/certbot/certbot/blob/main/certbot/CHANGELOG.md
