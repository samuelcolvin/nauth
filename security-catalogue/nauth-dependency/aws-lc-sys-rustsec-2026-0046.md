---
id: RUSTSEC-2026-0046, GHSA-vw5v-4f2q-w9xf, CVE-2026-3336, GHSA-cfwj-9wp5-wqvp
project: aws-lc-sys
category: nauth-dependency
published: 2026-03-02
severity: high
cvss: 7.5
affected: ">=0.24.0, <0.38.0"
fixed: "0.38.0"
class: certificate validation bypass
relevance: low
summary: "AWS-LC PKCS7_verify skipped chain checks for all but the last signer; aws-lc-sys fixed in 0.38.0, locked 0.48.0 is not affected"
---

# RUSTSEC-2026-0046: PKCS7_verify certificate chain validation bypass (AWS-LC)

## What happened
When a PKCS#7 object had several signers, AWS-LC `PKCS7_verify()` only verified the certificate chain of the final signer, so the other signers could use untrusted certificates. The bug affected aws-lc-sys from 0.24.0 until 0.38.0.

## Relevance to nauth
aws-lc-sys 0.48.0 is locked and fixed. Neither nauth nor its Rust dependencies call PKCS7_verify; aws-lc-rs does not expose PKCS#7. (Locked version: 0.48.0.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0046.html
- https://github.com/aws/aws-lc-rs/security/advisories/GHSA-vw5v-4f2q-w9xf
- https://github.com/aws/aws-lc/security/advisories/GHSA-cfwj-9wp5-wqvp
- https://nvd.nist.gov/vuln/detail/CVE-2026-3336
- https://aws.amazon.com/security/security-bulletins/2026-005-AWS
- https://github.com/aws/aws-lc-rs
- https://github.com/advisories/GHSA-vw5v-4f2q-w9xf
- https://osv.dev/vulnerability/RUSTSEC-2026-0046
