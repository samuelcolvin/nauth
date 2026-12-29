---
id: GHSA-ccgh-9g52-6vwg, CVE-2026-137480
project: traefik
category: proxy-webserver
published: 2026-11-12
severity: high
cvss: 7
affected: v3 >= v3.7.15, <= v3.7.17; v3 >= v3.8.0-rc.1, <= v3.8.0-rc.1
fixed: v3.7.18, v3.8.0-rc.2
class: identity header spoofing / mTLS bypass
relevance: medium
summary: "Ingress NGINX provider builds Ssl-Client-* headers per Ingress while mTLS applies per host, letting clients forge a verified client identity"
---

# GHSA-ccgh-9g52-6vwg: ingress-nginx client certificate authentication (auth-tls-secret) verification bypass and Ssl-Client-* header spoofing on shared hosts

## What happened
Since v3.7.15 client-certificate authentication applied per host using the first Ingress's settings, but the Ssl-Client-* headers were still produced from each Ingress's own annotations. An Ingress with verify-client on sharing a host with one using optional_no_ca forwarded Ssl-Client-Verify: SUCCESS with a client-chosen subject and issuer for an unverified certificate, and Ingresses without the relevant annotations had no middleware owning those headers, so client values reached the backend. A remote client could present a forged identity to a backend trusting these headers.

## Relevance to nauth
nauth has no mTLS, but the class (client-supplied copies of proxy-generated identity headers reaching the upstream) is nauth's concern. to_upstream in src/headers.rs strips nauth-jwt-assertion and forwarding headers but passes other identity-looking headers (Ssl-Client-*, X-Remote-User, X-Auth-Request-*). Fine as long as upstreams are told to trust only the signed JWT; worth documenting.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-ccgh-9g52-6vwg
- https://github.com/advisories/GHSA-ccgh-9g52-6vwg
- https://github.com/traefik/traefik/releases/tag/v3.7.18
- https://github.com/traefik/traefik/releases/tag/v3.8.0-rc.2
