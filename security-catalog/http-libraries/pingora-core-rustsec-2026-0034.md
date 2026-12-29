---
id: RUSTSEC-2026-0034, GHSA-hj7x-879w-vrp7, CVE-2026-2835
project: pingora-core
category: http-libraries
published: 2026-03-04
severity: critical
cvss: unknown
affected: "<0.8.0"
fixed: "0.8.0"
class: HTTP request smuggling / message framing
relevance: medium
summary: "pingora-core: HTTP Request Smuggling via HTTP/1.0 and Transfer-Encoding Misparsing (CVE-2026-2835); fixed in 0.8.0"
---

# RUSTSEC-2026-0034: HTTP Request Smuggling via HTTP/1.0 and Transfer-Encoding Misparsing

## What happened
The pingora-core crate was found to have this flaw: HTTP Request Smuggling via HTTP/1.0 and Transfer-Encoding Misparsing. Affected versions: <0.8.0; fixed in 0.8.0. Framing disagreements like this let an attacker hide one request inside another, so a front end and back end disagree about where messages end; that can bypass access rules applied by a proxy, poison caches or hand one client's response to another.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21. It does not use this code, but message framing between nauth and its upstream is the same trust boundary: nauth makes the authentication decision and the upstream trusts it. The equivalent hyper behaviour (chunk extensions, trailers, TE/CL handling, Upgrade/CONNECT) is worth covering with regression tests.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0034.html
- https://github.com/advisories/GHSA-hj7x-879w-vrp7
- https://github.com/cloudflare/pingora/security/advisories/GHSA-hj7x-879w-vrp7
- https://nvd.nist.gov/vuln/detail/CVE-2026-2835
- https://github.com/cloudflare/pingora
- https://osv.dev/vulnerability/RUSTSEC-2026-0034
