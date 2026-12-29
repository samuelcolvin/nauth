---
id: CVE-2026-134056, GHSA-h63c-583w-4qfw
project: aws-lc
category: nauth-dependency
published: 2026-11-23
severity: medium
cvss: 6.5
affected: AWS-LC < 5.7.0; >= 4.0.0, < 4.2.0; AWS-LC-FIPS >= 3.0.0, < 3.6.0; >= 2.0.0, < 2.0.18
fixed: AWS-LC 5.7.0, 4.2.0; AWS-LC-FIPS 3.6.0, 2.0.18
class: out-of-bounds write (one byte)
relevance: low
summary: "AWS-LC could write one byte past the documented minimum output buffer in multi-call CBC/ECB PKCS#7 decryption; aws-lc-sys 0.48.0 bundles AWS-LC 5.16.0, which is fixed"
---

# CVE-2026-134056: Out-of-bounds write in padded block cipher decryption

## What happened
When an application decrypted CBC or ECB ciphertext with PKCS#7 padding over two or more `EVP_DecryptUpdate` calls into a buffer sized to the documented minimum (`in_len + block_len - 1`), AWS-LC could write one byte past the end. The advisory says this can crash the application but does not disclose data. Single-call decryption, unpadded modes and CTR/CFB/GCM were not affected.

## Relevance to nauth
aws-lc-sys 0.48.0 is locked and its bundled base.h reports AWS-LC 5.16.0, past the 5.7.0 fix. No RustSec entry was found for aws-lc-sys. nauth does not use CBC/ECB decryption (aws-lc-rs exposes AEADs for nauth's own crypto).

## References
- https://github.com/aws/aws-lc/security/advisories/GHSA-h63c-583w-4qfw
