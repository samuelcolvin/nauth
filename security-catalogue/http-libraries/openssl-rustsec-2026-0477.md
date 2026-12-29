---
id: RUSTSEC-2026-0477, GHSA-phqj-4mhp-q6mq, CVE-2026-45784
project: openssl
category: http-libraries
published: 2026-05-16
severity: medium
cvss: unknown
affected: ">=0.10.50, <0.10.80"
fixed: "0.10.80"
class: TLS / X.509 validation
relevance: low
summary: "openssl: Buffer overflow with AES key wrap with padding in `cipher_update_inplace` (CVE-2026-45784); fixed in 0.10.80"
---

# RUSTSEC-2026-0477: Buffer overflow with AES key wrap with padding in `cipher_update_inplace`

## What happened
The openssl crate was found to have this flaw: buffer overflow with AES key wrap with padding in `cipher_update_inplace`. Affected versions: >=0.10.50, <0.10.80; fixed in 0.10.80. TLS and certificate flaws can let an attacker impersonate a server, downgrade a connection, or crash a TLS endpoint.

## Relevance to nauth
nauth uses rustls 0.23.49 with aws-lc-rs and rustls-webpki for TLS; it shares no code with this project.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0477.html
- https://github.com/advisories/GHSA-phqj-4mhp-q6mq
- https://github.com/rust-openssl/rust-openssl/security/advisories/GHSA-phqj-4mhp-q6mq
- https://github.com/rust-openssl/rust-openssl
- https://crates.io/crates/openssl
- https://osv.dev/vulnerability/RUSTSEC-2026-0477
