---
id: GHSA-xv35-xp83-5wrf
project: aws-lc-rs (AWS-LC)
category: acme-tls
published: 2026-11-23
severity: medium
cvss: 6.5
affected: aws-lc-rs 1.8.0 to < 1.17.4 and 1.18.0; aws-lc-sys < 0.45.0; aws-lc-fips-sys < 0.13.17 and 0.14.0 to < 0.14.2
fixed: aws-lc-rs 1.17.4 / 1.18.1; aws-lc-sys 0.45.0; aws-lc-fips-sys 0.13.17 / 0.14.2
class: out-of-bounds write
relevance: medium
summary: "StreamingDecryptingKey can write past the minimum accepted output buffer when decrypting a padded block cipher over several calls (CVE-2026-134056)."
---

# GHSA-xv35-xp83-5wrf: StreamingDecryptingKey can write past the minimum accepted output buffer when decrypting a padded block cipher over several calls (CVE-2026-134056).

## What happened
With cbc_pkcs7 or ecb_pkcs7, calling update or less_safe_update more than once with an output buffer of the minimum accepted size lets update write 1 byte past the buffer and less_safe_update up to one block (16 bytes for AES). Single-call decryption and the CTR and CFB modes are unaffected. Code that calls EVP_DecryptUpdate through aws-lc-sys directly is affected in the same way as AWS-LC.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth's TLS is rustls 0.23.49 on aws-lc-rs 1.20.0; `deny.toml` bans ring, openssl-sys and native-tls. `make lint` runs `cargo deny check advisories`, which fails on a locked crate with an advisory, and it passes on this branch. A panic in a connection's task ends that connection only.

## References
- https://github.com/aws/aws-lc-rs/security/advisories/GHSA-xv35-xp83-5wrf
- https://github.com/aws/aws-lc/security/advisories/GHSA-h63c-583w-4qfw
