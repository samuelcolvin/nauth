---
id: GHSA-m6wx-622r-48r9
project: traefik
category: proxy-webserver
published: 2026-08-21
severity: high
cvss: 7
affected: v3 >= v3.7.1, <= v3.7.10
fixed: v3.7.11
class: authorization bypass (cross-namespace reference)
relevance: low
summary: "Kubernetes Ingress service middleware bypasses crossProviderNamespaces"
---

# GHSA-m6wx-622r-48r9: Kubernetes Ingress service middleware bypasses crossProviderNamespaces

## What happened
Traefik's Kubernetes Ingress provider enforced the crossProviderNamespaces allowlist for router middlewares and serversTransport annotations but not for the service.middlewares annotation on a Service. A tenant in a non-allowlisted namespace could attach an operator-owned middleware from another provider to their own Service, for example one that injects a backend credential, and read that credential.

## Relevance to nauth
Kubernetes control-plane isolation; nauth has no multi-tenant configuration providers.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-m6wx-622r-48r9
- https://github.com/advisories/GHSA-m6wx-622r-48r9
