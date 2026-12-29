---
id: GHSA-mwrr-6hp4-pxr6, CVE-2026-114640
project: traefik
category: proxy-webserver
published: 2026-10-07
severity: high
cvss: 7
affected: v3 >= v3.7.0, <= v3.7.13
fixed: v3.7.14
class: identity header spoofing
relevance: medium
summary: "Ingress NGINX provider forwards client-supplied Ssl-Client-* identity headers on the plaintext HTTP router"
---

# GHSA-mwrr-6hp4-pxr6: Ingress-NGINX provider forwards forged Ssl-Client-* identity headers on its HTTP route

## What happened
For an Ingress using auth-tls-pass-certificate-to-upstream, the middleware owning the Ssl-Client-* headers was attached only to the TLS router. The plaintext HTTP router for the same Ingress forwarded these headers as the client sent them; normally it only redirects, but with ssl-redirect: "false" it reached the backend. An unauthenticated client could send Ssl-Client-Verify: SUCCESS with a chosen subject and issuer, and a backend trusting those fields authorized it with no certificate presented.

## Relevance to nauth
Class: client copies of proxy-owned identity headers reaching the upstream. nauth's own identity header (nauth-jwt-assertion) is removed and re-set in to_upstream in src/headers.rs on every path, including unauthenticated public_paths requests (jwt None leaves it removed). Other identity-like headers (Ssl-Client-*, X-Remote-User) pass through; upstreams should trust only the signed JWT.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-mwrr-6hp4-pxr6
- https://github.com/advisories/GHSA-mwrr-6hp4-pxr6
- https://github.com/traefik/traefik/releases/tag/v3.7.14
