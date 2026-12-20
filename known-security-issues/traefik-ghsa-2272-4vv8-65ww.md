---
id: GHSA-2272-4vv8-65ww
project: traefik
category: proxy-webserver
published: 2026-10-07
severity: medium
cvss: 6.9
affected: v2 <= v2.11.57; v3 >= v3.0.0, <= v3.7.12
fixed: v2.11.58, v3.7.13
class: mTLS bypass (TLS option conflict fallback)
relevance: low
summary: "A negated Host matcher counts as serving the host, causing a TLS-option conflict that falls back to default options without client auth"
---

# GHSA-2272-4vv8-65ww: Negated Host matcher causes a TLS option conflict that disables client-certificate authentication on the excluded host

## What happened
When deducing a router's domains from its rule, Traefik counted a negated Host matcher (for example !Host(`secure.example.com`)) as a host it serves. If another router served that host with non-default TLS options, Traefik saw a conflict and fell back to default options for both, which request no client certificate. The protected host then accepted unauthenticated clients; the downgrade was logged at ERROR, and core.strictTLSOptions=true prevented it.

## Relevance to nauth
nauth does not terminate TLS itself (src/server.rs serves a plain TcpListener; the scheme comes from site.url in src/config.rs) and has no client-certificate or per-host TLS options, so there is no analogue.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-2272-4vv8-65ww
- https://github.com/advisories/GHSA-2272-4vv8-65ww
- https://github.com/traefik/traefik/releases/tag/v2.11.58
- https://github.com/traefik/traefik/releases/tag/v3.7.13
