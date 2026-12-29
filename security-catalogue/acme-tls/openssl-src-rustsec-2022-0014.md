---
id: RUSTSEC-2022-0014
project: openssl-src (OpenSSL)
category: acme-tls
published: 2022-03-15
severity: high
cvss: 7.5
affected: openssl-src < 111.18.0; 300.0.0 to < 300.0.5
fixed: 111.18.0, 300.0.5
class: infinite loop parsing certificate
relevance: low
summary: "BN_mod_sqrt() can loop for ever on a non-prime modulus, reachable when parsing a certificate with crafted elliptic curve parameters (CVE-2022-0778)."
---

# RUSTSEC-2022-0014: BN_mod_sqrt() can loop for ever on a non-prime modulus, reachable when parsing a certificate with crafted elliptic curve parameters (CVE-2022-0778).

## What happened
BN_mod_sqrt is used when parsing certificates that hold compressed elliptic curve points or explicit curve parameters with a compressed base point. A certificate with invalid explicit curve parameters triggers an infinite loop. Parsing happens before the signature is verified, so TLS clients reading server certificates, TLS servers reading client certificates and anything that accepts certificates or private keys from users can be hung.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth does not use this library. The class applies to nauth's TLS listener, which is rustls 0.23.49 with its defaults: a handshake in its own task with a timeout of `limits.header_timeout`, no client certificates and no early data.

## References
- https://osv.dev/vulnerability/RUSTSEC-2022-0014
- https://rustsec.org/advisories/RUSTSEC-2022-0014.html
- https://github.com/advisories/GHSA-x3mh-jvjw-3xwx
