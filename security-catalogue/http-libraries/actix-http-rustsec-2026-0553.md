---
id: RUSTSEC-2026-0553, CVE-2026-140392, GHSA-9543-cj4x-h76q
project: actix-http
category: http-libraries
published: 2026-11-16
severity: unknown
cvss: unknown
affected: "<3.21.3"
fixed: "3.21.3"
class: HTTP request smuggling / message framing
relevance: medium
summary: "actix-http: Malformed quoted chunk extensions can end HTTP/1.1 request bodies early (CVE-2026-140392); fixed in 3.21.3"
---

# RUSTSEC-2026-0553: Malformed quoted chunk extensions can end HTTP/1.1 request bodies early

## What happened
The actix-http crate was found to have this flaw: malformed quoted chunk extensions can end HTTP/1.1 request bodies early. Affected versions: <3.21.3; fixed in 3.21.3. Framing disagreements like this let an attacker hide one request inside another, so a front end and back end disagree about where messages end; that can bypass access rules applied by a proxy, poison caches or hand one client's response to another.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21. It does not use this code, but message framing between nauth and its upstream is the same trust boundary: nauth makes the authentication decision and the upstream trusts it. The equivalent hyper behaviour (chunk extensions, trailers, TE/CL handling, Upgrade/CONNECT) is worth covering with regression tests.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0553.html
- https://github.com/advisories/GHSA-9543-cj4x-h76q
- https://crates.io/crates/actix-http
- https://github.com/actix/actix-web/releases/tag/actix-http-v3.21.3
- https://github.com/actix/actix-web/security/advisories/GHSA-9543-cj4x-h76q
- https://osv.dev/vulnerability/RUSTSEC-2026-0553
