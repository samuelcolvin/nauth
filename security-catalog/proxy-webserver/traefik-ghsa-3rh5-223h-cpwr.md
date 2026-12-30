---
id: GHSA-3rh5-223h-cpwr
project: traefik
category: proxy-webserver
published: 2026-11-24
severity: high
cvss: unknown
affected: v3 >= v3.0.0, <= v3.7.19; v3 >= v3.8.0-rc.1, <= v3.8.0-rc.3
fixed: v3.7.20, v3.8.0
class: DoS (memory exhaustion)
relevance: low
summary: "Compress middleware Brotli writer holds megabytes of state per in-flight response with no bound"
---

# GHSA-3rh5-223h-cpwr: Unauthenticated memory exhaustion: the Compress middleware's Brotli writer holds megabytes per response in flight, unbounded (the Brotli counterpart of GHSA-x5pf-cqh3-2gv8)

## What happened
Brotli compression, on by default and chosen by any client sending Accept-Encoding: br, kept several megabytes of writer state per response until the response finished, growing with response size. An unauthenticated client could hold many compressed responses open, for example as streams on one HTTP/2 connection, and run Traefik out of memory. This is the Brotli counterpart of the zstd issue GHSA-x5pf-cqh3-2gv8.

## Relevance to nauth
nauth does not compress responses; bodies are streamed through unchanged (src/gateway/proxy.rs). The adjacent concern, per-response memory held while a slow client reads, is bounded by limits.concurrency (permit held until the body ends, src/server.rs).

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-3rh5-223h-cpwr
- https://github.com/advisories/GHSA-3rh5-223h-cpwr
- https://github.com/traefik/traefik/releases/tag/v3.7.20
- https://github.com/traefik/traefik/releases/tag/v3.8.0
