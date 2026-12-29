---
id: GHSA-9vrr-mv4r-2xhg
project: josepy (JOSE library used by certbot and the python acme library)
category: acme-tls
published: 2026-12-15
severity: high
cvss: 7.5
affected: josepy >= 1.0.0, <= 2.3.0
fixed: josepy 2.4.0 according to the Certbot 5.12.0 changelog (the advisory lists no patched version)
class: CPU exhaustion parsing an attacker-supplied JWK
relevance: low
summary: "Parsing an RSA JWK that includes the private exponent d reconstructs the private key with no limit on key size, before any signature is checked."
---

# GHSA-9vrr-mv4r-2xhg: Parsing an RSA JWK that includes the private exponent d reconstructs the private key with no limit on key size, before any signature is checked.

## What happened
JWKRSA.fields_from_json rebuilds the private key whenever d is present, recovering the prime factors with rsa_recover_prime_factors(n, e, d) or validating supplied CRT values; nothing bounds the size of n, e or d. The jwk header of a JWS is decoded with the general JWK.from_json while the JWS is deserialized, so an unauthenticated sender can cost the application many seconds of CPU with one small message. The advisory says this affects ACME servers and is unlikely to affect ACME clients such as Certbot.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `instant-acme` signs nauth's requests with aws-lc-rs, and nauth verifies no JWS from the authority. Key authorizations include the account key's thumbprint, as RFC 8555 requires.

## References
- https://github.com/certbot/josepy/security/advisories/GHSA-9vrr-mv4r-2xhg
- https://github.com/certbot/certbot/blob/main/certbot/CHANGELOG.md
