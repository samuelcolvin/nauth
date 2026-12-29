---
id: RUSTSEC-2026-0049, GHSA-pwjx-qhcg-rvj4, CVE-2026-93602
project: rustls-webpki
category: nauth-dependency
published: 2026-03-20
severity: medium
cvss: 4.4
affected: ">=0.102.0-alpha.0, <0.103.10"
fixed: "0.103.10"
class: revocation check bypass
relevance: medium
summary: "rustls-webpki 0.102 to 0.103.9 only matched the first CRL distribution point; locked 0.103.17 is fixed"
---

# RUSTSEC-2026-0049: CRLs not considered authoritative due to faulty distribution point matching

## What happened
If a certificate listed more than one CRL distribution point, only the first was compared to each CRL's Issuing Distribution Point, so valid CRLs could be ignored. With the default deny policy this gave an UnknownRevocationStatus error; with an allow policy a revoked certificate could be accepted. Fixed in 0.103.10.

## Relevance to nauth
rustls-webpki 0.103.17 is locked and fixed; nauth does not configure CRLs. (Locked version: 0.103.17.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0049.html
- https://github.com/rustls/webpki/security/advisories/GHSA-pwjx-qhcg-rvj4
- https://github.com/rustls/webpki
- https://crates.io/crates/rustls-webpki
- https://github.com/advisories/GHSA-pwjx-qhcg-rvj4
- https://osv.dev/vulnerability/RUSTSEC-2026-0049
