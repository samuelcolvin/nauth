---
id: RUSTSEC-2026-0098, GHSA-965h-392x-2mh5, CVE-2026-93600
project: rustls-webpki
category: nauth-dependency
published: 2026-04-14
severity: low
cvss: 2.2
affected: "<0.103.12; >=0.104.0-alpha.1, <0.104.0-alpha.6"
fixed: 0.103.12, 0.104.0-alpha.6
class: certificate name-constraint bypass
relevance: medium
summary: "rustls-webpki before 0.103.12 ignored URI name constraints; locked 0.103.17 is fixed"
---

# RUSTSEC-2026-0098: Name constraints for URI names were incorrectly accepted

## What happened
URI name constraints in CA certificates were silently ignored instead of being enforced or rejected; they are now rejected outright. Exploiting it requires a misissued certificate from a constrained CA. Fixed in 0.103.12.

## Relevance to nauth
rustls-webpki 0.103.17 is locked and fixed. (Locked version: 0.103.17.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0098.html
- https://github.com/rustls/webpki/security/advisories/GHSA-965h-392x-2mh5
- https://github.com/rustls/webpki
- https://crates.io/crates/rustls-webpki
- https://github.com/advisories/GHSA-965h-392x-2mh5
- https://osv.dev/vulnerability/RUSTSEC-2026-0098
