---
id: RUSTSEC-2025-0010
project: ring
category: acme-tls
published: 2025-03-05
severity: unknown
cvss: unknown
affected: "< 0.17.0"
fixed: "0.17.0"
class: unmaintained versions
relevance: medium
summary: "ring versions before 0.17 are unmaintained."
---

# RUSTSEC-2025-0010: ring versions before 0.17 are unmaintained.

## What happened
The advisory is informational: ring 0.16.20 was released over four years earlier and is not maintained or tested. The project patches only its latest release, and backporting to versions before 0.17.10 is hard because of license changes. A dependency tree that still resolves ring 0.16 gets no security fixes.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth's TLS is rustls 0.23.49 on aws-lc-rs 1.20.0; `deny.toml` bans ring, openssl-sys and native-tls. `make lint` runs `cargo deny check advisories`, which fails on a locked crate with an advisory, and it passes on this branch. A panic in a connection's task ends that connection only.

## References
- https://osv.dev/vulnerability/RUSTSEC-2025-0010
- https://rustsec.org/advisories/RUSTSEC-2025-0010.html
