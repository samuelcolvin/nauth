---
id: RUSTSEC-2026-0045, GHSA-65p9-r9h6-22vj, CVE-2026-3337, GHSA-frmv-5gcm-jwxh, RUSTSEC-2026-0043
project: aws-lc-sys
category: nauth-dependency
published: 2026-03-02
severity: high
cvss: 5.9
affected: >=0.14.0, <0.38.0
fixed: 0.38.0
class: timing side channel
relevance: low
summary: "AWS-LC AES-CCM decryption leaked tag validity through timing; aws-lc-sys fixed in 0.38.0, locked 0.48.0 is not affected"
---

# RUSTSEC-2026-0045: Timing side channel in AES-CCM tag verification (AWS-LC)

## What happened
AES-CCM decryption through the EVP cipher API (`EVP_aes_*_ccm`) in AWS-LC compared the authentication tag in a way whose timing depended on the result. An attacker who can submit ciphertexts and time the responses could learn whether a forged tag was valid. aws-lc-sys bundles AWS-LC, so the crate was affected from 0.14.0 until 0.38.0.

## Relevance to nauth
aws-lc-sys 0.48.0 is locked (through aws-lc-rs 1.20.0, used by rustls, jsonwebtoken, object_store and nauth directly); it is past the fix. nauth and rustls do not use AES-CCM; TLS uses AES-GCM and ChaCha20-Poly1305. (Locked version: 0.48.0.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0045.html
- https://github.com/aws/aws-lc-rs/security/advisories/GHSA-65p9-r9h6-22vj
- https://github.com/aws/aws-lc/security/advisories/GHSA-frmv-5gcm-jwxh
- https://nvd.nist.gov/vuln/detail/CVE-2026-3337
- https://aws.amazon.com/security/security-bulletins/2026-005-AWS
- https://github.com/aws/aws-lc-rs
- https://rustsec.org/advisories/RUSTSEC-2026-0043.html
- https://github.com/advisories/GHSA-65p9-r9h6-22vj
- https://osv.dev/vulnerability/RUSTSEC-2026-0045
