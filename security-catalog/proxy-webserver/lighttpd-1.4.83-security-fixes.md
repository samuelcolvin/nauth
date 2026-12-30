---
id: lighttpd-1.4.83 (no CVE found)
project: lighttpd
category: proxy-webserver
published: 2026-06-14
severity: unknown
cvss: unknown
affected: lighttpd before 1.4.83
fixed: "1.4.83"
class: response framing validation (backend Content-Length), missing return
relevance: medium
summary: "lighttpd 1.4.83 security fixes beyond CVE-2026-10730: reject invalid backend Content-Length and a missing return on a non-default path"
---

# lighttpd-1.4.83 (no CVE found): Other security fixes in lighttpd 1.4.83

## What happened
The 1.4.83 release (described as "security fixes; bug fixes; tighten resource management") lists three changes tagged security: "reject req header CGI conflicts" (CVE-2026-10730, filed separately), "reject invalid Content-Length from backend" (issue #3309) and "missing return on non-default path". I found no CVE or detailed write-up for the last two; their impact is unknown. The release also disabled HTTP/1.1 `Upgrade: h2c` by default.

## Relevance to nauth
The backend Content-Length check is the relevant one: nauth parses upstream responses with hyper's client (src/gateway/proxy.rs), which refuses invalid or conflicting Content-Length, and `to_client()` drops Transfer-Encoding before hyper re-frames the response for the client. nauth also never offers h2c upgrade. Medium as a class; nothing found to change.

## References
- https://www.lighttpd.net/2026/06/14/1.4.83/
- https://www.lighttpd.net/
