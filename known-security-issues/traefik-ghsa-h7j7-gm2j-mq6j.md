---
id: GHSA-h7j7-gm2j-mq6j
project: traefik
category: proxy-webserver
published: 2026-12-18
severity: high
cvss: 7
affected: v3 >= v3.5.0-rc1, <= v3.7.22; v3 >= v3.8.0-rc.1, <= v3.8.2
fixed: v3.7.23, v3.8.3
class: auth bypass (client-supplied trusted headers)
relevance: high
summary: "Ingress NGINX provider forwards client X-Original-URL/X-Original-Method/X-Real-IP etc. to the auth-url service, which authorizes on them"
---

# GHSA-h7j7-gm2j-mq6j: Kubernetes Ingress NGINX provider: forged X-Original-URL header bypasses auth-url external authentication

## What happened
With the auth-url annotation (or globalAuthURL), Traefik passed the client's own X-Original-URL, X-Original-URI, X-Original-Method, X-Auth-Request-Redirect, X-Real-IP and X-Sent-From headers to the external auth service, whereas ingress-nginx sets them from the real request. An auth service that authorizes on these (Authelia, for example) evaluated a URL the client chose, so a forged X-Original-URL pointing at an allowed URL got an unauthenticated request through, and a signed-in user could reach apps restricted to other groups. Patched versions set these headers from the request and drop client values.

## Relevance to nauth
to_upstream in src/headers.rs strips X-Forwarded-*, Forwarded and X-Real-IP, and X-Original-URL, X-Original-URI, X-Rewrite-URL and X-Original-Method with the rest of `OVERRIDES`. Some upstream frameworks (Symfony, IIS URL Rewrite, some Spring and PHP setups) take the request path from X-Original-URL/X-Rewrite-URL, so nauth removes those headers: a request for a site.public_paths path carrying X-Original-URL: /admin reaches such an upstream without the header. Consider stripping these headers in to_upstream.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-h7j7-gm2j-mq6j
- https://github.com/advisories/GHSA-h7j7-gm2j-mq6j
- https://github.com/traefik/traefik/releases/tag/v3.7.23
- https://github.com/traefik/traefik/releases/tag/v3.8.3
