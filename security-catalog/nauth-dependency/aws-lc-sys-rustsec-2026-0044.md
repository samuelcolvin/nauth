---
id: RUSTSEC-2026-0044, GHSA-394x-vwmw-crm3
project: aws-lc-sys
category: nauth-dependency
published: 2026-03-19
severity: high
cvss: unknown
affected: ">=0.32.0, <0.39.0"
fixed: "0.39.0"
class: certificate name-constraint bypass
relevance: low
summary: "AWS-LC skipped name-constraint checks for wildcard or raw UTF-8 CNs that X509_check_host still accepted; aws-lc-sys fixed in 0.39.0"
---

# RUSTSEC-2026-0044: X.509 name constraints bypass via wildcard or Unicode CN (AWS-LC)

## What happened
AWS-LC did not treat Common Names containing wildcards or raw UTF-8 as DNS identifiers when enforcing a CA's name constraints, yet `X509_check_host` would still match such a CN when the certificate had no dNSName SAN. A constrained intermediate could therefore issue a certificate that escaped its constraints and still be used for hostname checks. Affected aws-lc-sys 0.32.0 until 0.39.0.

## Relevance to nauth
aws-lc-sys 0.48.0 is locked and fixed. nauth verifies certificates through rustls-webpki, not AWS-LC's X509 verifier, so this path was not used. (Locked version: 0.48.0.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0044.html
- https://crates.io/crates/aws-lc-sys
- https://github.com/aws/aws-lc-rs/security/advisories/GHSA-394x-vwmw-crm3
- https://github.com/aws/aws-lc-rs
- https://github.com/advisories/GHSA-394x-vwmw-crm3
- https://osv.dev/vulnerability/RUSTSEC-2026-0044
