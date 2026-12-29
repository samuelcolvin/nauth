---
id: RUSTSEC-2024-0336
project: rustls
category: acme-tls
published: 2024-04-19
severity: high
cvss: 7.5
affected: "< 0.21.11; 0.22.0 to < 0.22.4; 0.23.0 to < 0.23.5"
fixed: 0.21.11, 0.22.4, 0.23.5
class: handshake infinite loop (DoS)
relevance: medium
summary: "ConnectionCommon::complete_io never terminates when a close_notify alert arrives during the handshake (CVE-2024-32650)."
---

# RUSTSEC-2024-0336: ConnectionCommon::complete_io never terminates when a close_notify alert arrives during the handshake (CVE-2024-32650).

## What happened
If a peer sends a close_notify alert while the handshake is still in progress, complete_io loops without terminating, so one connection can pin a thread. rustls::Stream and rustls::StreamOwned call complete_io and are affected. The advisory says tokio-rustls and rustls-ffi do not call complete_io and are not affected.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `server::serve` accepts a connection and spawns a task before the TLS handshake, so a slow handshake does not hold the accept loop, and the handshake must finish within `limits.header_timeout`. `silent_connections_are_closed` checks a connection with no handshake and one that is silent after it. The locked rustls is 0.23.49 with aws-lc-rs 1.20.0, and `make lint` runs `cargo deny check advisories`, which fails on a locked crate with an advisory. Still open: no limit on the number of connections or handshakes in progress.

## References
- https://osv.dev/vulnerability/RUSTSEC-2024-0336
- https://rustsec.org/advisories/RUSTSEC-2024-0336.html
- https://github.com/advisories/GHSA-6g7w-8wpp-frhj
- https://github.com/rustls/rustls/security/advisories/GHSA-6g7w-8wpp-frhj
