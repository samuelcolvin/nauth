---
id: GHSA-mhjw-hmjv-p99x
project: traefik
category: proxy-webserver
published: 2026-10-07
severity: medium
cvss: 6.3
affected: v2 >= v2.11.0, <= v2.11.57; v3 >= v3.0.0, <= v3.7.13
fixed: v2.11.58, v3.7.14
class: race condition
relevance: low
summary: "Per-connection NTLM/Kerberos sticky round tripper slot written without synchronization by concurrent HTTP/2 and HTTP/3 streams"
---

# GHSA-mhjw-hmjv-p99x: Unsynchronized write to the per-connection sticky round tripper shared by concurrent HTTP/2 streams

## What happened
When a backend challenged with NTLM or Negotiate, Traefik stored a dedicated round tripper in the client connection context, read and written without locking. HTTP/2 and HTTP/3 multiplex concurrent requests on one connection, so racing requests could replace a round tripper in use, orphaning backend connections and breaking connection-bound auth, and a torn read could crash the process. The fix adds a mutex and keeps the first stored round tripper.

## Relevance to nauth
nauth keeps no per-connection mutable upstream state (src/gateway/proxy.rs uses a shared, thread-safe hyper client). No analogue.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-mhjw-hmjv-p99x
- https://github.com/advisories/GHSA-mhjw-hmjv-p99x
- https://github.com/traefik/traefik/releases/tag/v2.11.58
- https://github.com/traefik/traefik/releases/tag/v3.7.14
