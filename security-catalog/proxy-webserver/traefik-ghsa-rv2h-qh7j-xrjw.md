---
id: GHSA-rv2h-qh7j-xrjw
project: traefik
category: proxy-webserver
published: 2026-10-07
severity: high
cvss: 7
affected: v3 >= v3.7.0, <= v3.7.13
fixed: v3.7.14
class: mTLS bypass (name collision)
relevance: low
summary: "Ingress NGINX provider: auth-tls-secret names differing by dot vs dash collide, so one host is gated by another host's CA"
---

# GHSA-rv2h-qh7j-xrjw: Ingress-NGINX provider: colliding auth-tls-secret names merge two client CAs into one TLS option, so a host is gated by another host's CA

## What happened
The TLS option name for an auth-tls-secret Ingress was derived from the secret's namespace and name with dots replaced by dashes. Secrets such as my.secret and my-secret produced the same option name, and the second Ingress silently reused the first one's option, so a host requiring certificates from its own CA accepted certificates from the other CA and refused its own clients. In v3.7.0 to v3.7.10 Ingress names could collide the same way.

## Relevance to nauth
nauth does not terminate TLS itself (src/server.rs serves a plain TcpListener; the scheme comes from site.url in src/config.rs) and has no client-certificate or per-host TLS options, so there is no analogue.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-rv2h-qh7j-xrjw
- https://github.com/advisories/GHSA-rv2h-qh7j-xrjw
- https://github.com/traefik/traefik/releases/tag/v3.7.14
