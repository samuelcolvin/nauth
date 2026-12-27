---
id: RUSTSEC-2020-0019
project: tokio-rustls
category: acme-tls
published: 2020-05-19
severity: high
cvss: 7.5
affected: 0.12.0 to < 0.12.3; 0.13.0 to < 0.13.1
fixed: 0.12.3, 0.13.1
class: unbounded read buffering (DoS)
relevance: medium
summary: "tokio-rustls reads buffer without limit because process_new_packets is not called right after read (CVE-2020-35875)."
---

# RUSTSEC-2020-0019: tokio-rustls reads buffer without limit because process_new_packets is not called right after read (CVE-2020-35875).

## What happened
tokio-rustls did not call process_new_packets immediately after read, so the termination condition wants_read always returned true. While incoming data arrived faster than it was processed and the reader did not return pending, data kept being buffered. A peer can use this to exhaust memory.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth's TLS is rustls 0.23.49 on aws-lc-rs 1.20.0; `deny.toml` bans ring, openssl-sys and native-tls. `make lint` runs `cargo deny check advisories`, which fails on a locked crate with an advisory, and it passes on this branch. A panic in a connection's task ends that connection only.

## References
- https://osv.dev/vulnerability/RUSTSEC-2020-0019
- https://rustsec.org/advisories/RUSTSEC-2020-0019.html
- https://github.com/advisories/GHSA-2jfv-g3fh-xq3v
