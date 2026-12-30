---
id: GHSA-hrpp-p4fc-wwf8
project: traefik
category: proxy-webserver
published: 2026-10-21
severity: high
cvss: 7
affected: v2 <= v2.11.59; v3 >= v3.0.0, <= v3.7.15
fixed: v2.11.60, v3.7.16
class: auth bypass (connection-bound credential reuse)
relevance: medium
summary: "ForwardAuth subrequests share one auth-server connection pool, leaking NTLM/Negotiate-bound identity across clients"
---

# GHSA-hrpp-p4fc-wwf8: ForwardAuth shares the auth-server connection pool, leaking NTLM/Negotiate-bound identity across clients

## What happened
ForwardAuth sent its authentication subrequests through a pool shared by every client of the middleware. With an auth server using a connection-bound scheme (NTLM or Negotiate, as with IIS Windows Authentication), a connection authenticated by one user could be reused for another client's subrequest, which then got a success response carrying the victim's identity, forwarded to the backend through authResponseHeaders. The Ingress NGINX auth-url path in v3.7 was affected too. Earlier fixes had isolated connection-bound auth only on the backend proxy path.

## Relevance to nauth
nauth makes no auth subrequests; it checks credentials itself (src/gateway/auth.rs) and signs identity into a per-request JWT. nauth forwards through one shared hyper connection pool (Proxy::new in src/gateway/proxy.rs), but to_upstream in src/headers.rs removes Authorization and HOP_BY_HOP includes Proxy-Authorization, so a client cannot run an NTLM/Negotiate handshake with the upstream and no connection-bound identity can land in the pool. Keep it that way: never forward client credentials on pooled upstream connections, and treat an upstream that binds identity to a TCP connection as unsupported; identity must travel only in the per-request Nauth-Jwt-Assertion header.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-hrpp-p4fc-wwf8
- https://github.com/advisories/GHSA-hrpp-p4fc-wwf8
- https://github.com/traefik/traefik/releases/tag/v2.11.60
- https://github.com/traefik/traefik/releases/tag/v3.7.16
