---
id: GHSA-fh26-gfpp-7xxx
project: traefik
category: proxy-webserver
published: 2026-10-07
severity: high
cvss: 7
affected: v2 <= v2.11.57; v3 >= v3.0.0, <= v3.7.13
fixed: v2.11.58, v3.7.14
class: mTLS bypass (missing TLS state)
relevance: low
summary: "SNI check is skipped when req.TLS is nil, which Go 1.27 leaves unset for HTTP/2 requests with :scheme http over TLS"
---

# GHSA-fh26-gfpp-7xxx: snicheck skips the check when `req.TLS` is nil (HTTP/2 `:scheme http`)

## What happened
Traefik's SNI check ensures a request on a TLS connection is only served by a router whose TLS options match the negotiated ones, but it was skipped when the request had no TLS state. Built with Go 1.27, HTTP/2 requests sent with :scheme http over TLS carried no TLS state, so a client could reach a router requiring client certificates without one. Official builds (Go 1.26) were not exposed; third-party Go 1.27 builds were.

## Relevance to nauth
nauth does not terminate TLS itself (src/server.rs serves a plain TcpListener; the scheme comes from site.url in src/config.rs) and has no client-certificate or per-host TLS options, so there is no analogue. Related point that holds: nauth never takes the scheme from the request (:scheme or X-Forwarded-Proto); forward() in src/server.rs uses site.https from config.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-fh26-gfpp-7xxx
- https://github.com/advisories/GHSA-fh26-gfpp-7xxx
- https://github.com/traefik/traefik/releases/tag/v2.11.58
- https://github.com/traefik/traefik/releases/tag/v3.7.14
