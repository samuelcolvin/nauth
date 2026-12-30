---
id: GHSA-cw35-4q88-3rmp
project: traefik
category: proxy-webserver
published: 2026-10-07
severity: high
cvss: 7
affected: v2 >= v2.11.0, <= v2.11.57; v3 >= v3.0.0, <= v3.7.13
fixed: v2.11.58, v3.7.14
class: TLS policy bypass (wrong transport reused)
relevance: low
summary: "Connection-scoped NTLM/Kerberos round tripper not keyed by service, so one ServersTransport's TLS config is used for another service's backend"
---

# GHSA-cw35-4q88-3rmp: Connection-scoped NTLM/Kerberos sticky round tripper is not keyed by service, applying one service TLS client config to another

## What happened
The dedicated round tripper Traefik kept per client connection for NTLM/Negotiate backends carried the full transport config, including TLS client settings, but the slot was shared across all ServersTransports. Once armed by one service, it was reused for later requests on that client connection to other services, so their backend connections used the first service's root CAs, server name and verification, and presented its client certificate. A client could arm the slot with a request to one service and then hit another on the same keep-alive connection.

## Relevance to nauth
nauth has one upstream connection type (plain HTTP to a local child or configured upstream, src/gateway/proxy.rs and src/upstream.rs) and no per-service TLS client config, so there is no analogue.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-cw35-4q88-3rmp
- https://github.com/advisories/GHSA-cw35-4q88-3rmp
- https://github.com/traefik/traefik/releases/tag/v2.11.58
- https://github.com/traefik/traefik/releases/tag/v3.7.14
