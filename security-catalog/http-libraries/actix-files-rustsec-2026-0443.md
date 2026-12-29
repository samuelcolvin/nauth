---
id: RUSTSEC-2026-0443, CVE-2026-134347, GHSA-8hcm-m7r7-frwc
project: actix-files
category: http-libraries
published: 2026-11-06
severity: unknown
cvss: unknown
affected: "<0.7.4"
fixed: "0.7.4"
class: HTTP/2 protocol handling / DoS
relevance: medium
summary: "actix-files: Hidden file disclosure through Windows short names (CVE-2026-134347); fixed in 0.7.4"
---

# RUSTSEC-2026-0443: Hidden file disclosure through Windows short names

## What happened
The actix-files crate was found to have this flaw: hidden file disclosure through Windows short names. Affected versions: <0.7.4; fixed in 0.7.4. A remote client can usually trigger HTTP/2 flaws of this kind cheaply over a single connection, exhausting memory or CPU, crashing the server or confusing routing.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21, serving HTTP/2 through hyper-util's auto server. This project's code is not used, but the attack class applies to h2; nauth's src/server.rs sets HTTP/2 limits, which should be checked against this pattern.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0443.html
- https://github.com/advisories/GHSA-8hcm-m7r7-frwc
- https://crates.io/crates/actix-files
- https://github.com/actix/actix-web/commit/f2c83122d244e4ba38514ee3fe1fd42a110dc3f0
- https://osv.dev/vulnerability/RUSTSEC-2026-0443
