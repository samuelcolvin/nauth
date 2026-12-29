---
id: RUSTSEC-2026-0099, GHSA-xgp8-3hg3-c2mh, CVE-2026-93601
project: rustls-webpki
category: nauth-dependency
published: 2026-04-14
severity: low
cvss: 2.2
affected: "<0.103.12; >=0.104.0-alpha.1, <0.104.0-alpha.6"
fixed: 0.103.12, 0.104.0-alpha.6
class: certificate name-constraint bypass
relevance: medium
summary: "rustls-webpki before 0.103.12 let wildcard names satisfy permitted DNS subtrees; locked 0.103.17 is fixed"
---

# RUSTSEC-2026-0099: Name constraints accepted for certificates asserting a wildcard name

## What happened
A permitted-subtree constraint such as `accept.example.com` was treated as satisfied by a certificate for `*.example.com`, which could cover names outside the constraint. It needs a misissued certificate from a constrained CA and mirrors Go's CVE-2025-61727. Fixed in 0.103.12.

## Relevance to nauth
rustls-webpki 0.103.17 is locked and fixed. (Locked version: 0.103.17.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0099.html
- https://github.com/rustls/webpki/security/advisories/GHSA-xgp8-3hg3-c2mh
- https://github.com/rustls/webpki
- https://crates.io/crates/rustls-webpki
- https://github.com/advisories/GHSA-xgp8-3hg3-c2mh
- https://osv.dev/vulnerability/RUSTSEC-2026-0099
