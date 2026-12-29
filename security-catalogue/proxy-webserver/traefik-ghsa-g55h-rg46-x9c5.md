---
id: GHSA-g55h-rg46-x9c5
project: traefik
category: proxy-webserver
published: 2026-08-21
severity: high
cvss: 8.2
affected: v2 <= v2.11.54; v3 >= v3.0.0, <= v3.7.10
fixed: v2.11.55, v3.7.11
class: mTLS bypass (TLS option conflict)
relevance: low
summary: "TLS option confusion in multi-host routers can bypass mTLS for protected hosts"
---

# GHSA-g55h-rg46-x9c5: TLS option confusion in multi-host routers can bypass mTLS for protected hosts

## What happened
When several routers served the same host with different TLS options, Traefik fell back to the default TLS options, and for a multi-host router it applied that fallback to every host in the rule, including hosts not in conflict. A router requiring client certificates for one host could therefore stop enforcing them because of an unrelated conflict on another host.

## Relevance to nauth
nauth has no client-certificate authentication or per-host TLS options; not applicable.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-g55h-rg46-x9c5
- https://github.com/advisories/GHSA-g55h-rg46-x9c5
