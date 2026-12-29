---
id: RUSTSEC-2026-0388, CVE-2026-105298, GHSA-mgg9-6xw2-jfgp
project: pingora-core
category: http-libraries
published: 2026-10-20
severity: unknown
cvss: unknown
affected: "<0.9.0"
fixed: "0.9.0"
class: HTTP/2 protocol handling / DoS
relevance: medium
summary: "pingora-core: Pingora HTTP/2 :authority and Host header mismatch enables cache poisoning and host-based access control bypass (CVE-2026-105298); fixed in 0.9.0"
---

# RUSTSEC-2026-0388: Pingora HTTP/2 :authority and Host header mismatch enables cache poisoning and host-based access control bypass

## What happened
The pingora-core crate was found to have this flaw: pingora HTTP/2 :authority and Host header mismatch enables cache poisoning and host-based access control bypass. Affected versions: <0.9.0; fixed in 0.9.0. A remote client can usually trigger HTTP/2 flaws of this kind cheaply over a single connection, exhausting memory or CPU, crashing the server or confusing routing.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21, serving HTTP/2 through hyper-util's auto server. This project's code is not used, but the attack class applies to h2; nauth's src/server.rs sets HTTP/2 limits, which should be checked against this pattern.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0388.html
- https://github.com/advisories/GHSA-mgg9-6xw2-jfgp
- https://crates.io/crates/pingora-core
- https://github.com/cloudflare/pingora/commit/915590a91811877795531f6ba0927a3138b5cb4b
- https://github.com/cloudflare/pingora/commit/ffab8302d08d4292d1924eb8fe84647fd5cb8e76
- https://osv.dev/vulnerability/RUSTSEC-2026-0388
