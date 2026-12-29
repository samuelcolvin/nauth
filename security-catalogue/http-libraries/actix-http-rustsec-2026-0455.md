---
id: RUSTSEC-2026-0455, CVE-2026-134341, GHSA-7p9w-p5qm-5gc5
project: actix-http
category: http-libraries
published: 2026-11-06
severity: unknown
cvss: unknown
affected: "<3.20.3"
fixed: "3.20.3"
class: HTTP/2 protocol handling / DoS
relevance: medium
summary: "actix-http: Large-window Brotli bodies bypass decompression memory limits (CVE-2026-134341); fixed in 3.20.3"
---

# RUSTSEC-2026-0455: Large-window Brotli bodies bypass decompression memory limits

## What happened
The actix-http crate was found to have this flaw: large-window Brotli bodies bypass decompression memory limits. Affected versions: <3.20.3; fixed in 3.20.3. A remote client can usually trigger HTTP/2 flaws of this kind cheaply over a single connection, exhausting memory or CPU, crashing the server or confusing routing.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21, serving HTTP/2 through hyper-util's auto server. This project's code is not used, but the attack class applies to h2; nauth's src/server.rs sets HTTP/2 limits, which should be checked against this pattern.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0455.html
- https://github.com/advisories/GHSA-7p9w-p5qm-5gc5
- https://crates.io/crates/actix-http
- https://github.com/actix/actix-web/commit/61c6a15c1c0e505a5cd6842610a5f1faea432a83
- https://osv.dev/vulnerability/RUSTSEC-2026-0455
