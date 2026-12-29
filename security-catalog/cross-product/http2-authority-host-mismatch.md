---
id: CVE-2026-105298, CVE-2026-59900, CVE-2026-93569, CVE-2026-6790
project: ":authority vs Host mismatch: Cloudflare Pingora, Netty codec-http2, Eclipse Jetty"
category: cross-product
published: 2026-07-14
severity: high
cvss: 8.2 (CVE-2026-93569); 6.9 (CVE-2026-59900); 6.3 (CVE-2026-105298); 5.3 (CVE-2026-6790)
affected: Pingora < 0.9.0; Netty < 4.1.136.Final / 4.2.16.Final; Jetty 9.4.0-9.4.60 and later lines
fixed: Pingora 0.9.0; Netty 4.1.136.Final, 4.2.16.Final; Jetty per vendor
class: Host confusion / routing and access-control bypass
relevance: medium
summary: "Proxies checked :authority (or the absolute-form target) but forwarded a different client Host header, enabling cache poisoning and host-based access-control bypass"
---

# HTTP/2 :authority and Host header disagreement

## What happened
Several proxies accepted requests where the HTTP/2 `:authority` pseudo-header (or an HTTP/1.1 absolute-form target) and the `Host` header named different hosts. Pingora before 0.9.0 (CVE-2026-105298) ran filters, cache keys and logs on `:authority` but forwarded the client's `Host` to the upstream, and accepted userinfo in `:authority`. Netty's HTTP/2-to-HTTP/1.x translator did not deduplicate `:authority` and a literal `host` header (CVE-2026-59900), and its HTTP/1-to-HTTP/2 path let a conflicting Host override the absolute-form authority (CVE-2026-93569). Jetty (CVE-2026-6790) did not enforce that the request authority matches Host as RFC 9110/9112 require. The impact is cache poisoning, virtual-host escape and bypass of host-based rules.

## Relevance to nauth
nauth checks the requested host using the URI authority first and the Host header only as a fallback (server.rs `requested_host`), then overwrites Host with `site.host` before forwarding (proxy.rs), so the Pingora pattern (check one, forward the other) appears closed. Remaining tests: an HTTP/2 request with `:authority` = site and a different literal `host` header, an HTTP/1.1 absolute-form target with a different Host, userinfo in `:authority` (`user@site`), and duplicate Host headers; nauth should reject rather than silently pick one. Also note the `/.well-known/jwks.json` exemption from the host check is the only host-agnostic route.

## References
- https://github.com/cloudflare/pingora
- https://www.cve.org/CVERecord?id=CVE-2026-105298
- https://github.com/netty/netty/security/advisories/GHSA-c69g-56f8-xwqj
- https://access.redhat.com/security/cve/cve-2026-93569
- https://gitlab.eclipse.org/security/cve-assignment/-/work_items/99
