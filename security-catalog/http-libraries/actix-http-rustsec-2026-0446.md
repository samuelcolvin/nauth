---
id: RUSTSEC-2026-0446, CVE-2026-134342, GHSA-2q7f-mf9f-5qhr
project: actix-http
category: http-libraries
published: 2026-11-06
severity: unknown
cvss: unknown
affected: "<3.20.2"
fixed: "3.20.2"
class: HTTP request smuggling / message framing
relevance: medium
summary: "actix-http: Request smuggling through malformed chunked request trailers (CVE-2026-134342); fixed in 3.20.2"
---

# RUSTSEC-2026-0446: Request smuggling through malformed chunked request trailers

## What happened
The actix-http crate was found to have this flaw: request smuggling through malformed chunked request trailers. Affected versions: <3.20.2; fixed in 3.20.2. Framing disagreements like this let an attacker hide one request inside another, so a front end and back end disagree about where messages end; that can bypass access rules applied by a proxy, poison caches or hand one client's response to another.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21. It does not use this code, but message framing between nauth and its upstream is the same trust boundary: nauth makes the authentication decision and the upstream trusts it. The equivalent hyper behaviour (chunk extensions, trailers, TE/CL handling, Upgrade/CONNECT) is worth covering with regression tests.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0446.html
- https://github.com/advisories/GHSA-2q7f-mf9f-5qhr
- https://crates.io/crates/actix-http
- https://github.com/actix/actix-web/commit/feed12e9ec59b39abe90590bf48ae6399ed45b56
- https://osv.dev/vulnerability/RUSTSEC-2026-0446
