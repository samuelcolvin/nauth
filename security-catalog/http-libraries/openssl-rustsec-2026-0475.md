---
id: RUSTSEC-2026-0475, GHSA-ghm9-cr32-g9qj, CVE-2026-41681
project: openssl
category: http-libraries
published: 2026-04-19
severity: high
cvss: unknown
affected: ">=0.10.39, <0.10.78"
fixed: "0.10.78"
class: cryptographic implementation flaw
relevance: low
summary: "openssl: Buffer overflow in `MdCtxRef::digest_final` (CVE-2026-41681); fixed in 0.10.78"
---

# RUSTSEC-2026-0475: Buffer overflow in `MdCtxRef::digest_final`

## What happened
The openssl crate was found to have this flaw: buffer overflow in `MdCtxRef::digest_final`. Affected versions: >=0.10.39, <0.10.78; fixed in 0.10.78. Crypto-library flaws of this kind can weaken confidentiality or integrity, or cause memory errors on crafted inputs.

## Relevance to nauth
nauth's cryptography comes from aws-lc-rs/aws-lc-sys and rustls; it shares no code with this project.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0475.html
- https://github.com/advisories/GHSA-ghm9-cr32-g9qj
- https://github.com/rust-openssl/rust-openssl/security/advisories/GHSA-ghm9-cr32-g9qj
- https://nvd.nist.gov/vuln/detail/CVE-2026-41681
- https://github.com/rust-openssl/rust-openssl/pull/2608
- https://github.com/rust-openssl/rust-openssl/commit/826c3888b77add418b394770e2b2e3a72d9f92fe
- https://osv.dev/vulnerability/RUSTSEC-2026-0475
