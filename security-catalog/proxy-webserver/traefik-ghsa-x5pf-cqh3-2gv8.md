---
id: GHSA-x5pf-cqh3-2gv8
project: traefik
category: proxy-webserver
published: 2026-11-12
severity: high
cvss: 8.7
affected: v3 >= v3.1.0, <= v3.7.17; v3 >= v3.8.0-rc.1, <= v3.8.0-rc.1
fixed: v3.7.18, v3.8.0-rc.2
class: DoS (memory exhaustion)
relevance: low
summary: "Compress middleware zstd encoder pins about 18 MiB per in-flight response"
---

# GHSA-x5pf-cqh3-2gv8: Unauthenticated memory-exhaustion DoS: the Compress middleware pins ~18 MiB of zstd encoder state per in-flight response

## What happened
When zstd was enabled (the default), the Compress middleware created its encoder with library defaults, which keep about 18 MiB per response until it completes. An unauthenticated client opening many concurrent requests and reading slowly could make Traefik hold unbounded memory and crash. Patched versions bound encoder memory to under 1 MiB per response.

## Relevance to nauth
nauth does not compress responses (src/gateway/proxy.rs streams bodies as they are); in-flight responses are capped by limits.concurrency in src/server.rs.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-x5pf-cqh3-2gv8
- https://github.com/advisories/GHSA-x5pf-cqh3-2gv8
- https://github.com/traefik/traefik/releases/tag/v3.7.18
- https://github.com/traefik/traefik/releases/tag/v3.8.0-rc.2
