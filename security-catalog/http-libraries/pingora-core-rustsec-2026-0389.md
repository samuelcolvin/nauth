---
id: RUSTSEC-2026-0389, CVE-2026-105297, GHSA-7gpj-mj4q-x62x
project: pingora-core
category: http-libraries
published: 2026-10-20
severity: unknown
cvss: unknown
affected: "<0.8.1"
fixed: "0.8.1"
class: HTTP/2 protocol handling / DoS
relevance: medium
summary: "pingora-core: Pingora HTTP/2 server memory exhaustion through unbounded default header-list and concurrent-stream limits (CVE-2026-105297); fixed in 0.8.1"
---

# RUSTSEC-2026-0389: Pingora HTTP/2 server memory exhaustion through unbounded default header-list and concurrent-stream limits

## What happened
The pingora-core crate was found to have this flaw: pingora HTTP/2 server memory exhaustion through unbounded default header-list and concurrent-stream limits. Affected versions: <0.8.1; fixed in 0.8.1. A remote client can usually trigger HTTP/2 flaws of this kind cheaply over a single connection, exhausting memory or CPU, crashing the server or confusing routing.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21, serving HTTP/2 through hyper-util's auto server. This project's code is not used, but the attack class applies to h2; nauth's src/server.rs sets HTTP/2 limits, which should be checked against this pattern.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0389.html
- https://github.com/advisories/GHSA-7gpj-mj4q-x62x
- https://crates.io/crates/pingora-core
- https://github.com/cloudflare/pingora/commit/d193c8d49b8b7c1c1ede93183759caa4f6906bbd
- https://osv.dev/vulnerability/RUSTSEC-2026-0389
