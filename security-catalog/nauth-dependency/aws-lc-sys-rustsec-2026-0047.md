---
id: RUSTSEC-2026-0047, GHSA-hfpc-8r3f-gw53, CVE-2026-3338, GHSA-jchq-39cv-q4wj
project: aws-lc-sys
category: nauth-dependency
published: 2026-03-02
severity: high
cvss: 7.5
affected: ">=0.24.0, <0.38.0"
fixed: "0.38.0"
class: signature verification bypass
relevance: low
summary: "AWS-LC PKCS7_verify did not check signatures correctly when authenticated attributes were present; locked aws-lc-sys 0.48.0 is fixed"
---

# RUSTSEC-2026-0047: PKCS7_verify signature validation bypass with authenticated attributes (AWS-LC)

## What happened
AWS-LC `PKCS7_verify()` could accept a PKCS#7 object carrying authenticated attributes without properly verifying the signature over them, so a forged signed message could pass. aws-lc-sys 0.24.0 up to 0.38.0 bundled the vulnerable code.

## Relevance to nauth
aws-lc-sys 0.48.0 is locked and fixed. PKCS#7 is not used by nauth, rustls or aws-lc-rs. (Locked version: 0.48.0.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0047.html
- https://github.com/aws/aws-lc-rs/security/advisories/GHSA-hfpc-8r3f-gw53
- https://github.com/aws/aws-lc/security/advisories/GHSA-jchq-39cv-q4wj
- https://nvd.nist.gov/vuln/detail/CVE-2026-3338
- https://aws.amazon.com/security/security-bulletins/2026-005-AWS
- https://github.com/aws/aws-lc-rs
- https://github.com/advisories/GHSA-hfpc-8r3f-gw53
- https://osv.dev/vulnerability/RUSTSEC-2026-0047
