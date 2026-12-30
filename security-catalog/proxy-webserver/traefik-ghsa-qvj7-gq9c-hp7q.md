---
id: GHSA-qvj7-gq9c-hp7q
project: traefik
category: proxy-webserver
published: 2026-10-07
severity: high
cvss: 7
affected: v3 >= v3.7.13, <= v3.7.13
fixed: v3.7.14
class: auth bypass (alternate route without middleware)
relevance: low
summary: "Ingress NGINX provider: the HTTP router generated for an ssl-passthrough Ingress ignores auth and allow-list annotations"
---

# GHSA-qvj7-gq9c-hp7q: Kubernetes Ingress NGINX provider: ssl-passthrough sibling HTTP router serves the auth-protected backend without auth

## What happened
Since v3.7.13 an Ingress with ssl-passthrough got, beside its TCP passthrough router, an HTTP router on the non-TLS entry points that proxied to the backend. It was built outside the normal per-rule processing, so the Ingress's access-control annotations (auth-type, auth-url, whitelist-source-range) were never applied to it. Unauthenticated clients hitting the HTTP entry point with that host reached the backend with no auth or allow-listing, and nothing was logged.

## Relevance to nauth
Kubernetes provider issue. nauth has a single path into the upstream (route() in src/server.rs to Auth::proxy in src/gateway/auth.rs), so there is no second generated route that could miss the check.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-qvj7-gq9c-hp7q
- https://github.com/advisories/GHSA-qvj7-gq9c-hp7q
- https://github.com/traefik/traefik/releases/tag/v3.7.14
