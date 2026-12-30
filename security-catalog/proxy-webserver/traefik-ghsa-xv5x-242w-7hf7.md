---
id: GHSA-xv5x-242w-7hf7
project: traefik
category: proxy-webserver
published: 2026-11-02
severity: high
cvss: 7.5
affected: v2 >= v2.11.58, <= v2.11.60; v3 >= v3.7.14, <= v3.7.16
fixed: v2.11.61, v3.7.17
class: DoS (resource leak)
relevance: low
summary: "Any NTLM/Negotiate Authorization header allocates a per-connection backend transport that is never released"
---

# GHSA-xv5x-242w-7hf7: Per-connection backend transport leak from unauthenticated Negotiate/NTLM headers (3.7.14+)

## What happened
From v2.11.58 and v3.7.14, Traefik allocated a dedicated backend transport for a client connection as soon as a request carried Authorization with the NTLM or Negotiate scheme, with no valid credential or backend challenge needed. The transport, its idle backend connection and goroutines were not freed when the client disconnected, and FastProxy had the same pattern. An unauthenticated client opening many short connections could exhaust memory, file descriptors and backend connections, whether or not NTLM backends were configured.

## Relevance to nauth
nauth allocates no per-connection upstream state based on client headers; src/gateway/proxy.rs uses one shared hyper client. The general rule (no per-client allocation that outlives the client, keyed on unauthenticated input) holds today.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-xv5x-242w-7hf7
- https://github.com/advisories/GHSA-xv5x-242w-7hf7
- https://github.com/traefik/traefik/releases/tag/v2.11.61
- https://github.com/traefik/traefik/releases/tag/v3.7.17
