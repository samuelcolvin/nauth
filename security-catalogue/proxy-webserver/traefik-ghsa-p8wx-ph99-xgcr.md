---
id: GHSA-p8wx-ph99-xgcr
project: traefik
category: proxy-webserver
published: 2026-10-16
severity: high
cvss: 7
affected: v3 >= v3.7.0-ea.1, <= v3.7.14
fixed: v3.7.15
class: mTLS bypass (TLS option conflict fallback)
relevance: low
summary: "Ingress NGINX provider: auth-tls-secret mTLS silently disabled when another Ingress on the same host lacks it"
---

# GHSA-p8wx-ph99-xgcr: ingress-nginx provider: mTLS (auth-tls-secret) silently disabled for a host when another Ingress on the same host has no matching auth-tls annotation

## What happened
The provider attached the client-auth TLS option per Ingress instead of per host. When another Ingress declared a path on the same host without the same auth-tls settings, the conflicting options made Traefik fall back to the default TLS options, which request no client certificate (unless core.strictTLSOptions was set). Unauthenticated clients could then reach backends meant to require a certificate.

## Relevance to nauth
nauth does not terminate TLS itself (src/server.rs serves a plain TcpListener; the scheme comes from site.url in src/config.rs) and has no client-certificate or per-host TLS options, so there is no analogue.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-p8wx-ph99-xgcr
- https://github.com/advisories/GHSA-p8wx-ph99-xgcr
- https://github.com/traefik/traefik/releases/tag/v3.7.15
