---
id: RUSTSEC-2025-0009
project: ring
category: acme-tls
published: 2025-03-06
severity: medium
cvss: 6.6
affected: "< 0.17.12"
fixed: "0.17.12"
class: panic on integer overflow check
relevance: medium
summary: "Some AES functions in ring panic when overflow checking is enabled; a crafted QUIC packet can trigger it (CVE-2025-4432)."
---

# RUSTSEC-2025-0009: Some AES functions in ring panic when overflow checking is enabled; a crafted QUIC packet can trigger it (CVE-2025-4432).

## What happened
ring::aead::quic::HeaderProtectionKey::new_mask() may panic when overflow checks are on, which a QUIC peer can induce with a crafted packet and which happens by chance about once in 2**32 packets. AES_128_GCM and AES_256_GCM can also panic on 64-bit targets when about 64 GB is processed in one chunk; TLS and SSH are not affected because they split data into small records. Overflow checks are off in release builds unless enabled in the profile or RUSTFLAGS. The 6.6 score is CVSS v4.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth's TLS is rustls 0.23.49 on aws-lc-rs 1.20.0; `deny.toml` bans ring, openssl-sys and native-tls. `make lint` runs `cargo deny check advisories`, which fails on a locked crate with an advisory, and it passes on this branch. A panic in a connection's task ends that connection only.

## References
- https://osv.dev/vulnerability/RUSTSEC-2025-0009
- https://rustsec.org/advisories/RUSTSEC-2025-0009.html
- https://github.com/advisories/GHSA-4p46-pwfr-66x6
