---
id: GHSA-28hp-c82p-8vqj
project: traefik
category: proxy-webserver
published: 2026-10-16
severity: low
cvss: 2.1
affected: v3 >= v3.7.11, <= v3.7.14
fixed: v3.7.15
class: authorization bypass (cache skips check)
relevance: low
summary: "Ingress NGINX provider: TLS-option cache hit skips the cross-namespace check on auth-tls-secret, letting an Ingress use another namespace's CA secret"
---

# GHSA-28hp-c82p-8vqj: Kubernetes Ingress NGINX provider: a TLS-option cache hit skips the cross-namespace authorization check, letting an Ingress use another namespace's CA secret

## What happened
With allowCrossNamespaceResources disabled, the cross-namespace check for the auth-tls-secret annotation ran only when a client-auth TLS option was first built. A later Ingress referencing an already-used CA secret reused the shared option unchecked, so a user in one namespace could have another namespace's CA enforced on their routes and learn whether that secret exists and is in use. The secret's contents were not disclosed.

## Relevance to nauth
Kubernetes control-plane issue; no analogue in nauth.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-28hp-c82p-8vqj
- https://github.com/advisories/GHSA-28hp-c82p-8vqj
- https://github.com/traefik/traefik/releases/tag/v3.7.15
