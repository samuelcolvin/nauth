---
id: RUSTSEC-2025-0134
project: rustls-pemfile
category: acme-tls
published: 2025-11-28
severity: unknown
cvss: unknown
affected: all versions
fixed: none (migrate to rustls-pki-types >= 1.9.0 PemObject)
class: unmaintained crate
relevance: medium
summary: "rustls-pemfile is unmaintained; its repository has been archived since August 2025."
---

# RUSTSEC-2025-0134: rustls-pemfile is unmaintained; its repository has been archived since August 2025.

## What happened
The advisory is informational: the crate is no longer maintained and users should use the PEM parsing in rustls-pki-types (the PemObject trait, since 1.9.0). The last rustls-pemfile release is a thin wrapper around that same code. No vulnerability is described.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth's TLS is rustls 0.23.49 on aws-lc-rs 1.20.0; `deny.toml` bans ring, openssl-sys and native-tls. `make lint` runs `cargo deny check advisories`, which fails on a locked crate with an advisory, and it passes on this branch. A panic in a connection's task ends that connection only.

## References
- https://osv.dev/vulnerability/RUSTSEC-2025-0134
- https://rustsec.org/advisories/RUSTSEC-2025-0134.html
