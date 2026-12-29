---
id: RUSTSEC-2026-0104, GHSA-82j2-j2ch-gfr8, CVE-2026-93599
project: rustls-webpki
category: nauth-dependency
published: 2026-04-22
severity: high
cvss: 7.5
affected: "<0.103.13; >=0.104.0-alpha.1, <0.104.0-alpha.7"
fixed: 0.103.13, 0.104.0-alpha.7
class: panic / denial of service
relevance: medium
summary: "rustls-webpki before 0.103.13 panicked on an empty BIT STRING in a CRL IssuingDistributionPoint; locked 0.103.17 is fixed"
---

# RUSTSEC-2026-0104: Reachable panic in certificate revocation list parsing

## What happened
Parsing a CRL whose IssuingDistributionPoint had an empty `onlySomeReasons` BIT STRING panicked, before the CRL signature was checked. Applications that load CRLs from untrusted places could be crashed. Fixed in 0.103.13.

## Relevance to nauth
rustls-webpki 0.103.17 is locked and fixed; nauth does not parse CRLs. (Locked version: 0.103.17.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0104.html
- https://github.com/rustls/webpki/security/advisories/GHSA-82j2-j2ch-gfr8
- https://github.com/rustls/webpki
- https://crates.io/crates/rustls-webpki
- https://github.com/advisories/GHSA-82j2-j2ch-gfr8
- https://osv.dev/vulnerability/RUSTSEC-2026-0104
