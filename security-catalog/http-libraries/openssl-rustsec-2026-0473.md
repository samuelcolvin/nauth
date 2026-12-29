---
id: RUSTSEC-2026-0473, GHSA-pqf5-4pqq-29f5, CVE-2026-41676
project: openssl
category: http-libraries
published: 2026-04-19
severity: high
cvss: unknown
affected: ">=0.9.27, <0.10.78"
fixed: "0.10.78"
class: cryptographic implementation flaw
relevance: low
summary: "openssl: Buffer overflow in `Deriver::derive` and `PkeyCtxRef::derive` with OpenSSL 1.1.x (CVE-2026-41676); fixed in 0.10.78"
---

# RUSTSEC-2026-0473: Buffer overflow in `Deriver::derive` and `PkeyCtxRef::derive` with OpenSSL 1.1.x

## What happened
The openssl crate was found to have this flaw: buffer overflow in `Deriver::derive` and `PkeyCtxRef::derive` with OpenSSL 1.1.x. Affected versions: >=0.9.27, <0.10.78; fixed in 0.10.78. Crypto-library flaws of this kind can weaken confidentiality or integrity, or cause memory errors on crafted inputs.

## Relevance to nauth
nauth's cryptography comes from aws-lc-rs/aws-lc-sys and rustls; it shares no code with this project.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0473.html
- https://github.com/advisories/GHSA-pqf5-4pqq-29f5
- https://github.com/rust-openssl/rust-openssl/security/advisories/GHSA-pqf5-4pqq-29f5
- https://nvd.nist.gov/vuln/detail/CVE-2026-41676
- https://github.com/rust-openssl/rust-openssl/pull/2606
- https://github.com/rust-openssl/rust-openssl/commit/09b425e5f59a2466d806e71a83a9a449c914c596
- https://osv.dev/vulnerability/RUSTSEC-2026-0473
