---
id: RUSTSEC-2025-0004
project: openssl (rust-openssl)
category: acme-tls
published: 2025-02-02
severity: medium
cvss: 6.3
affected: "< 0.10.70"
fixed: "0.10.70"
class: use after free in ALPN selection
relevance: low
summary: "ssl::select_next_proto can return a slice into the server buffer with the lifetime of the client buffer (CVE-2025-24898)."
---

# RUSTSEC-2025-0004: ssl::select_next_proto can return a slice into the server buffer with the lifetime of the client buffer (CVE-2025-24898).

## What happened
select_next_proto, used in the ALPN select callback, could return a slice that points into the server argument but carries the lifetime of the client argument. If the server protocol list is built inside the callback and dropped before the result is used, the server reads freed memory, which can crash it or send arbitrary memory contents to the client. 0.10.70 ties the output lifetime to both inputs. The 6.3 score is CVSS v4.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth does not use this library. The class applies to nauth's TLS listener, which is rustls 0.23.49 with its defaults: a handshake in its own task with a timeout of `limits.header_timeout`, no client certificates and no early data.

## References
- https://osv.dev/vulnerability/RUSTSEC-2025-0004
- https://rustsec.org/advisories/RUSTSEC-2025-0004.html
- https://github.com/advisories/GHSA-rpmj-rpgj-qmpm
