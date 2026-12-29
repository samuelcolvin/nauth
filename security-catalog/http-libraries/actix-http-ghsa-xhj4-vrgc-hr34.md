---
id: GHSA-xhj4-vrgc-hr34, CVE-2026-73051
project: actix-http
category: http-libraries
published: 2026-04-22
severity: medium
cvss: unknown
affected: "<3.12.1"
fixed: "3.12.1"
class: HTTP request smuggling / message framing
relevance: medium
summary: "actix-http: actix-http has HTTP/1.1 CL.TE Request Smuggling (CVE-2026-73051); fixed in 3.12.1"
---

# GHSA-xhj4-vrgc-hr34: actix-http has HTTP/1.1 CL.TE Request Smuggling

## What happened
The actix-http crate was found to have this flaw: actix-http has HTTP/1.1 CL.TE Request Smuggling. Affected versions: <3.12.1; fixed in 3.12.1. Framing disagreements like this let an attacker hide one request inside another, so a front end and back end disagree about where messages end; that can bypass access rules applied by a proxy, poison caches or hand one client's response to another.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21. It does not use this code, but message framing between nauth and its upstream is the same trust boundary: nauth makes the authentication decision and the upstream trusts it. The equivalent hyper behaviour (chunk extensions, trailers, TE/CL handling, Upgrade/CONNECT) is worth covering with regression tests.

## References
- https://github.com/advisories/GHSA-xhj4-vrgc-hr34
- https://github.com/actix/actix-web/security/advisories/GHSA-xhj4-vrgc-hr34
- https://github.com/actix/actix-web
- https://github.com/actix/actix-web/releases/tag/http-v3.12.1
- https://www.rfc-editor.org/rfc/rfc9112.html#name-message-body-length
- https://osv.dev/vulnerability/GHSA-xhj4-vrgc-hr34
