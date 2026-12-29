---
id: GHSA-7vpc-68c2-vjw4
project: traefik
category: proxy-webserver
published: 2026-12-18
severity: high
cvss: 8.7
affected: v2 >= v2.0.0, <= v2.11.66; v3 >= v3.0.0, <= v3.7.22; v3 >= v3.8.0-rc.1, <= v3.8.2
fixed: v2.11.67, v3.7.23, v3.8.3
class: DoS (slowloris on TLS handshake)
relevance: low
summary: "TCP routers with TLS termination remove the read deadline after ClientHello, so the handshake has no timeout"
---

# GHSA-7vpc-68c2-vjw4: Unbounded TLS handshake on TCP routers with TLS termination allows stalled connections

## What happened
After reading a ClientHello on a TCP router that terminates TLS, Traefik cleared the entry point read deadline and ran the rest of the handshake without any timeout. A client could send a ClientHello and then go silent, holding the connection, its goroutine and file descriptors open indefinitely; many such connections exhaust the entry point. Plain TLS and Postgres STARTTLS were both affected. Patched versions bound the handshake with respondingTimeouts.readTimeout.

## Relevance to nauth
nauth does not terminate TLS (src/server.rs accepts plain TCP). The HTTP equivalent is covered by header_read_timeout on HTTP/1 and the keep-alive timeout on HTTP/2 in serve() in src/server.rs; whatever terminates TLS in front of nauth needs its own handshake timeout.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-7vpc-68c2-vjw4
- https://github.com/advisories/GHSA-7vpc-68c2-vjw4
- https://github.com/traefik/traefik/releases/tag/v2.11.67
- https://github.com/traefik/traefik/releases/tag/v3.7.23
- https://github.com/traefik/traefik/releases/tag/v3.8.3
