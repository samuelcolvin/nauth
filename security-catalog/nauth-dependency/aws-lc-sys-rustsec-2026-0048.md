---
id: RUSTSEC-2026-0048, GHSA-9f94-5g5w-gf6r, CVE-2026-4428, RUSTSEC-2026-0042
project: aws-lc-sys
category: nauth-dependency
published: 2026-03-19
severity: high
cvss: 7.4
affected: ">=0.15.0, <0.39.0"
fixed: "0.39.0"
class: revocation check bypass
relevance: low
summary: "AWS-LC mis-scoped partitioned CRLs so revoked certificates could pass; aws-lc-sys fixed in 0.39.0, locked 0.48.0 is not affected"
---

# RUSTSEC-2026-0048: CRL distribution point scope check logic error (AWS-LC)

## What happened
With CRL checking enabled and partitioned CRLs that use Issuing Distribution Point extensions, AWS-LC's distribution point matching was wrong and could treat a revoked certificate as unrevoked. Applications that do not enable `X509_V_FLAG_CRL_CHECK` were not affected. Affected aws-lc-sys 0.15.0 until 0.39.0 (AWS-LC before 1.71.0).

## Relevance to nauth
aws-lc-sys 0.48.0 is locked and fixed; nauth does not use AWS-LC X509 verification or CRLs. (Locked version: 0.48.0.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0048.html
- https://github.com/aws/aws-lc-rs/security/advisories/GHSA-9f94-5g5w-gf6r
- https://aws.amazon.com/security/security-bulletins/2026-010-AWS
- https://github.com/aws/aws-lc-rs
- https://rustsec.org/advisories/RUSTSEC-2026-0042.html
- https://crates.io/crates/aws-lc-sys
- https://github.com/advisories/GHSA-9f94-5g5w-gf6r
- https://osv.dev/vulnerability/RUSTSEC-2026-0048
