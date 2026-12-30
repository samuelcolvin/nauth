---
id: GHSA-cjr6-pf59-jq29
project: traefik
category: proxy-webserver
published: 2026-08-27
severity: high
cvss: unknown
affected: v3 >= v3.7.0, <= v3.7.11
fixed: v3.7.12
class: auth bypass
relevance: low
summary: "ingress-nginx from-to-www-redirect sibling router serves the auth-protected backend without auth"
---

# GHSA-cjr6-pf59-jq29: ingress-nginx from-to-www-redirect sibling router serves the auth-protected backend without auth

## What happened
In Traefik's Kubernetes ingress-nginx provider, an Ingress with both an auth annotation and from-to-www-redirect produced a second host-only router that carried just a RedirectRegex middleware but still pointed at the protected backend. RedirectRegex passes through requests its pattern does not match, and the pattern only allowed a numeric port while the host matcher accepted any authority, so a request with an empty or non-numeric port reached the backend with no authentication.

## Relevance to nauth
nauth has no Kubernetes provider or per-route middleware chains; every non-reserved path goes through auth.rs before src/gateway/proxy.rs forwards it. The general lesson (a non-terminal handler that falls through to a protected backend) does not map onto nauth's single routing decision in src/server.rs route().

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-cjr6-pf59-jq29
