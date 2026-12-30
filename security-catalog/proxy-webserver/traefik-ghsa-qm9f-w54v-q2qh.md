---
id: GHSA-qm9f-w54v-q2qh
project: traefik
category: proxy-webserver
published: 2026-10-07
severity: high
cvss: 7
affected: v2 >= v2.11.0, <= v2.11.57; v3 >= v3.0.0, <= v3.7.13
fixed: v2.11.58, v3.7.14
class: auth bypass (connection-bound credential reuse)
relevance: medium
summary: "Preauthenticated Negotiate on the first request authenticates a socket in the globally shared backend pool, which other clients then reuse"
---

# GHSA-qm9f-w54v-q2qh: Preauthenticated Negotiate contaminates Traefik's globally shared backend connection pool

## What happened
Traefik sent the first backend request of each frontend connection through a globally shared transport and only switched to an isolated per-connection transport after seeing an NTLM/Negotiate challenge in the response. A client that preauthenticated (sending a valid Negotiate token on the first request instead of waiting for a 401) authenticated a shared-pool socket, which stayed in the pool. Another, unauthenticated client could then be handed that socket and act with the victim's identity. Affected HTTP/1.1 and HTTP/2 frontends since v2.11.0/v3.0.0.

## Relevance to nauth
nauth forwards through one shared hyper connection pool (Proxy::new in src/gateway/proxy.rs), but to_upstream in src/headers.rs removes Authorization and HOP_BY_HOP includes Proxy-Authorization, so a client cannot run an NTLM/Negotiate handshake with the upstream and no connection-bound identity can land in the pool. Keep it that way: never forward client credentials on pooled upstream connections, and treat an upstream that binds identity to a TCP connection as unsupported; identity must travel only in the per-request Nauth-Jwt-Assertion header.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-qm9f-w54v-q2qh
- https://github.com/advisories/GHSA-qm9f-w54v-q2qh
- https://github.com/traefik/traefik/releases/tag/v2.11.58
- https://github.com/traefik/traefik/releases/tag/v3.7.14
