---
id: RUSTSEC-2026-0476, GHSA-xv59-967r-8726, CVE-2026-44662
project: openssl
category: http-libraries
published: 2026-05-04
severity: medium
cvss: unknown
affected: ">=0.10.0, <0.10.79"
fixed: "0.10.79"
class: TLS / X.509 validation
relevance: low
summary: "openssl: Buffer overflow with AES key wrap with padding in `cipher_update` (CVE-2026-44662); fixed in 0.10.79"
---

# RUSTSEC-2026-0476: Buffer overflow with AES key wrap with padding in `cipher_update`

## What happened
The openssl crate was found to have this flaw: buffer overflow with AES key wrap with padding in `cipher_update`. Affected versions: >=0.10.0, <0.10.79; fixed in 0.10.79. TLS and certificate flaws can let an attacker impersonate a server, downgrade a connection, or crash a TLS endpoint.

## Relevance to nauth
nauth uses rustls 0.23.49 with aws-lc-rs and rustls-webpki for TLS; it shares no code with this project.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0476.html
- https://github.com/advisories/GHSA-xv59-967r-8726
- https://github.com/rust-openssl/rust-openssl/security/advisories/GHSA-xv59-967r-8726
- https://nvd.nist.gov/vuln/detail/CVE-2026-44662
- https://github.com/rust-openssl/rust-openssl
- https://crates.io/crates/openssl
- https://osv.dev/vulnerability/RUSTSEC-2026-0476
