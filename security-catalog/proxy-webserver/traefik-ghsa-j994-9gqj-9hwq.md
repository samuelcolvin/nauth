---
id: GHSA-j994-9gqj-9hwq
project: traefik
category: proxy-webserver
published: 2026-08-21
severity: high
cvss: 8.2
affected: v3 >= v3.7.0, <= v3.7.10
fixed: v3.7.11
class: mTLS bypass (TLS option conflict)
relevance: low
summary: "Same-host Ingress TLS option conflict disables client-certificate authentication"
---

# GHSA-j994-9gqj-9hwq: Same-host Ingress TLS option conflict disables client-certificate authentication

## What happened
Traefik's Kubernetes Ingress NGINX provider named the TLS option for an auth-tls-secret Ingress after the Ingress, so two Ingresses on the same host with the same client CA produced two "conflicting" TLS options. Traefik resolves such conflicts by falling back to the default TLS configuration, which does not request client certificates, so client-certificate authentication was silently disabled for that host.

## Relevance to nauth
nauth has no mTLS or per-host TLS options; not applicable.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-j994-9gqj-9hwq
- https://github.com/advisories/GHSA-j994-9gqj-9hwq
