---
id: GHSA-53qr-784g-cj35
project: traefik
category: proxy-webserver
published: 2026-10-07
severity: high
cvss: 7
affected: v3 >= v3.2.0, <= v3.7.13
fixed: v3.7.14
class: auth bypass (connection-bound credential reuse)
relevance: medium
summary: "FastProxy backend pool ignores NTLM/Negotiate connection isolation, handing a victim-authenticated backend connection to other clients"
---

# GHSA-53qr-784g-cj35: FastProxy backend connection pool leaks connection-bound NTLM/Negotiate identity to unauthenticated clients

## What happened
Traefik isolates NTLM/Negotiate backend auth by pinning the authenticated backend connection to the client's frontend connection. With experimental.fastProxy enabled, plain http:// backends went through FastProxy's own pool, keyed only by transport and target, which did not apply this isolation. A new unauthenticated client could be given a backend connection on which a victim had completed a handshake and act as that victim. Requires fastProxy, a plain HTTP connection-bound-auth backend and keep-alive.

## Relevance to nauth
nauth forwards through one shared hyper connection pool (Proxy::new in src/gateway/proxy.rs), but to_upstream in src/headers.rs removes Authorization and HOP_BY_HOP includes Proxy-Authorization, so a client cannot run an NTLM/Negotiate handshake with the upstream and no connection-bound identity can land in the pool. Keep it that way: never forward client credentials on pooled upstream connections, and treat an upstream that binds identity to a TCP connection as unsupported; identity must travel only in the per-request Nauth-Jwt-Assertion header.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-53qr-784g-cj35
- https://github.com/advisories/GHSA-53qr-784g-cj35
- https://github.com/traefik/traefik/releases/tag/v3.7.14
