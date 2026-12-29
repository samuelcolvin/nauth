---
id: RUSTSEC-2026-0552, CVE-2026-150303, GHSA-9w4r-xc43-v236
project: actix-http
category: http-libraries
published: 2026-11-16
severity: unknown
cvss: unknown
affected: "<3.21.1"
fixed: "3.21.1"
class: HTTP request smuggling / message framing
relevance: medium
summary: "actix-http: Bare LF in chunked trailers can consume pipelined requests or stall body decoding (CVE-2026-150303); fixed in 3.21.1"
---

# RUSTSEC-2026-0552: Bare LF in chunked trailers can consume pipelined requests or stall body decoding

## What happened
The actix-http crate was found to have this flaw: bare LF in chunked trailers can consume pipelined requests or stall body decoding. Affected versions: <3.21.1; fixed in 3.21.1. Framing disagreements like this let an attacker hide one request inside another, so a front end and back end disagree about where messages end; that can bypass access rules applied by a proxy, poison caches or hand one client's response to another.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21. It does not use this code, but message framing between nauth and its upstream is the same trust boundary: nauth makes the authentication decision and the upstream trusts it. The equivalent hyper behaviour (chunk extensions, trailers, TE/CL handling, Upgrade/CONNECT) is worth covering with regression tests.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0552.html
- https://github.com/advisories/GHSA-9w4r-xc43-v236
- https://crates.io/crates/actix-http
- https://github.com/actix/actix-web/releases/tag/actix-http-v3.21.1
- https://github.com/actix/actix-web/security/advisories/GHSA-9w4r-xc43-v236
- https://osv.dev/vulnerability/RUSTSEC-2026-0552
