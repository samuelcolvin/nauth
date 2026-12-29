---
id: RUSTSEC-2026-0181, GHSA-fx4f-mhw4-qm7j
project: vibeio-http
category: http-libraries
published: 2026-06-06
severity: medium
cvss: unknown
affected: "<0.3.2"
fixed: "0.3.2"
class: HTTP request smuggling / message framing
relevance: medium
summary: "vibeio-http: DoS vulnerability in HTTP/1.x chunked encoding parser triggered by maliciously crafted chunk lengths; fixed in 0.3.2"
---

# RUSTSEC-2026-0181: DoS vulnerability in HTTP/1.x chunked encoding parser triggered by maliciously crafted chunk lengths

## What happened
The vibeio-http crate was found to have this flaw: doS vulnerability in HTTP/1.x chunked encoding parser triggered by maliciously crafted chunk lengths. Affected versions: <0.3.2; fixed in 0.3.2. Framing disagreements like this let an attacker hide one request inside another, so a front end and back end disagree about where messages end; that can bypass access rules applied by a proxy, poison caches or hand one client's response to another.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21. It does not use this code, but message framing between nauth and its upstream is the same trust boundary: nauth makes the authentication decision and the upstream trusts it. The equivalent hyper behaviour (chunk extensions, trailers, TE/CL handling, Upgrade/CONNECT) is worth covering with regression tests.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0181.html
- https://github.com/advisories/GHSA-fx4f-mhw4-qm7j
- https://github.com/ferronweb/vibeio-http
- https://github.com/ferronweb/vibeio-http/blob/main/CHANGELOG.md#vibeio-http-032
- https://crates.io/crates/vibeio-http
- https://osv.dev/vulnerability/RUSTSEC-2026-0181
