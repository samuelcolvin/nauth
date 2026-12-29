---
id: RUSTSEC-2023-0044
project: openssl (rust-openssl)
category: acme-tls
published: 2023-06-20
severity: medium
cvss: 4.5
affected: "< 0.10.55"
fixed: "0.10.55"
class: buffer over-read in hostname verification setup
relevance: low
summary: "X509VerifyParamRef::set_host reads past the buffer when given an empty string (CVE-2023-53159)."
---

# RUSTSEC-2023-0044: X509VerifyParamRef::set_host reads past the buffer when given an empty string (CVE-2023-53159).

## What happened
When set_host was passed an empty string, the crate let OpenSSL call strlen on it, which read arbitrary memory until a NUL byte was found. The function is the one used to configure the hostname a peer certificate must match.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth does not use this library. The class applies to nauth's TLS listener, which is rustls 0.23.49 with its defaults: a handshake in its own task with a timeout of `limits.header_timeout`, no client certificates and no early data.

## References
- https://osv.dev/vulnerability/RUSTSEC-2023-0044
- https://rustsec.org/advisories/RUSTSEC-2023-0044.html
- https://github.com/advisories/GHSA-xcf7-rvmh-g6q4
