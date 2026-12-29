---
id: CVE-2026-33805, CVE-2026-71849, CVE-2026-55458
project: "Connection-header / hop-by-hop handling in proxies: @fastify/reply-from and @fastify/http-proxy, Hono proxy helper, Caddy"
category: cross-product
published: 2026-04-15
severity: critical
cvss: 9.0 (CVE-2026-33805); 3.7 (CVE-2026-71849); 2.9 (CVE-2026-55458)
affected: "@fastify/reply-from <= 12.6.1, @fastify/http-proxy <= 11.4.3; hono 4.7.0-4.12.33; Caddy < 2.11.5"
fixed: "@fastify/reply-from 12.6.2; hono 4.12.34; Caddy 2.11.5"
class: Hop-by-hop header abuse
relevance: high
summary: "Clients listed proxy-added headers in Connection so the proxy stripped them after adding them; other proxies leaked Connection-named or hop-by-hop headers on responses and 101 upgrades"
---

# Connection header abuse and hop-by-hop leaks in reverse proxies

## What happened
@fastify/reply-from processed the client's `Connection` header after the proxy had added its own headers, so a client could list security headers (identity, access-control) and have them stripped before reaching the upstream (CVE-2026-33805, CVSS 9.0). Hono's proxy helper did not remove response headers named in the origin's `Connection` header as RFC 9110 section 7.6.1 requires (CVE-2026-71849). Caddy handled an upstream 101 Switching Protocols response before its hop-by-hop removal, so hop-by-hop headers from the upstream leaked to the client on WebSocket upgrades (CVE-2026-55458).

## Relevance to nauth
headers.rs `remove_hop_by_hop` strips Connection-named headers before nauth inserts `Nauth-Jwt-Assertion`, `X-Forwarded-*`, `traceparent` and Host, so the Fastify ordering bug looks avoided; keep a test that `Connection: nauth-jwt-assertion, x-forwarded-for, host` still yields nauth's values upstream. Things to test further: `Connection: content-length` or `Connection: cookie` on a request with a body (does removing Content-Length change framing to the upstream?), and `to_client` on a 101 response, which saves `Upgrade` and re-inserts `Connection: upgrade` but should still drop other Connection-named and hop-by-hop headers from the upstream's 101 (the Caddy bug).

## References
- https://github.com/fastify/fastify-reply-from/security/advisories/GHSA-gwhp-pf74-vj37
- https://github.com/honojs/hono/security/advisories/GHSA-79qm-7rj5-m7r9
- https://github.com/caddyserver/caddy/security/advisories/GHSA-8qx7-j2v2-x6q5
- https://www.rfc-editor.org/rfc/rfc9110#section-7.6.1
