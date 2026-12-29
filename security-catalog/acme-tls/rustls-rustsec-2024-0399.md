---
id: RUSTSEC-2024-0399
project: rustls
category: acme-tls
published: 2024-11-22
severity: medium
cvss: 6.9
affected: 0.23.13 to < 0.23.18
fixed: "0.23.18"
class: network-reachable panic in acceptor
relevance: medium
summary: "Acceptor::accept panics when the received ClientHello is fragmented (CVE-2024-11738)."
---

# RUSTSEC-2024-0399: Acceptor::accept panics when the received ClientHello is fragmented (CVE-2024-11738).

## What happened
A bug introduced in rustls 0.23.13 makes rustls::server::Acceptor::accept panic if the TLS ClientHello arrives fragmented. Servers using tokio-rustls LazyConfigAcceptor or rustls-ffi rustls_acceptor_accept are affected; servers using tokio-rustls TlsAcceptor are not. Any unauthenticated client can trigger it before the handshake completes. The 6.9 score is the CVSS v4 score GitHub lists.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `server::serve` accepts a connection and spawns a task before the TLS handshake, so a slow handshake does not hold the accept loop, and the handshake must finish within `limits.header_timeout`. `silent_connections_are_closed` checks a connection with no handshake and one that is silent after it. The locked rustls is 0.23.49 with aws-lc-rs 1.20.0, and `make lint` runs `cargo deny check advisories`, which fails on a locked crate with an advisory. Still open: no limit on the number of connections or handshakes in progress.

## References
- https://osv.dev/vulnerability/RUSTSEC-2024-0399
- https://rustsec.org/advisories/RUSTSEC-2024-0399.html
- https://github.com/advisories/GHSA-qg5g-gv98-5ffh
