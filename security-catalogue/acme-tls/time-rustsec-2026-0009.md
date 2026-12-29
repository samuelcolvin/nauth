---
id: RUSTSEC-2026-0009
project: time
category: acme-tls
published: 2026-02-05
severity: medium
cvss: 6.8
affected: 0.3.6 to < 0.3.47
fixed: "0.3.47"
class: stack exhaustion in parser
relevance: medium
summary: "Parsing attacker-supplied input with the RFC 2822 format can exhaust the stack (CVE-2026-25727)."
---

# RUSTSEC-2026-0009: Parsing attacker-supplied input with the RFC 2822 format can exhaust the stack (CVE-2026-25727).

## What happened
The RFC 2822 parser recursed without a depth limit on deprecated, rarely used syntax of the format, so crafted input overflows the stack and aborts the process. Version 0.3.47 adds a recursion depth limit and returns an error. Limiting input length is the workaround. The 6.8 score is CVSS v4.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth's TLS is rustls 0.23.49 on aws-lc-rs 1.20.0; `deny.toml` bans ring, openssl-sys and native-tls. `make lint` runs `cargo deny check advisories`, which fails on a locked crate with an advisory, and it passes on this branch. A panic in a connection's task ends that connection only.

## References
- https://osv.dev/vulnerability/RUSTSEC-2026-0009
- https://rustsec.org/advisories/RUSTSEC-2026-0009.html
- https://github.com/advisories/GHSA-r6v5-fh4h-64xc
