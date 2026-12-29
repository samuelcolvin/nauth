---
id: RUSTSEC-2026-0463, GHSA-8c75-8mhr-p7r9, CVE-2026-41678
project: openssl
category: http-libraries
published: 2026-04-19
severity: high
cvss: unknown
affected: ">=0.10.24, <0.10.78"
fixed: "0.10.78"
class: cryptographic implementation flaw
relevance: low
summary: "openssl: Out-of-bounds write in `aes::unwrap_key` (CVE-2026-41678); fixed in 0.10.78"
---

# RUSTSEC-2026-0463: Out-of-bounds write in `aes::unwrap_key`

## What happened
The openssl crate was found to have this flaw: out-of-bounds write in `aes::unwrap_key`. Affected versions: >=0.10.24, <0.10.78; fixed in 0.10.78. Crypto-library flaws of this kind can weaken confidentiality or integrity, or cause memory errors on crafted inputs.

## Relevance to nauth
nauth's cryptography comes from aws-lc-rs/aws-lc-sys and rustls; it shares no code with this project.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0463.html
- https://github.com/advisories/GHSA-8c75-8mhr-p7r9
- https://github.com/rust-openssl/rust-openssl/security/advisories/GHSA-8c75-8mhr-p7r9
- https://nvd.nist.gov/vuln/detail/CVE-2026-41678
- https://github.com/rust-openssl/rust-openssl/pull/2604
- https://github.com/rust-openssl/rust-openssl/commit/718d07ff8ff7be417d5b7a6a0047f1607520b3b6
- https://osv.dev/vulnerability/RUSTSEC-2026-0463
