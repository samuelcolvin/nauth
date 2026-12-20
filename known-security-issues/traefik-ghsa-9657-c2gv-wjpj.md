---
id: GHSA-9657-c2gv-wjpj
project: traefik
category: proxy-webserver
published: 2026-11-24
severity: medium
cvss: 6.3
affected: v2 >= v2.0.0, <= v2.11.63; v3 >= v3.0.0, <= v3.7.19; v3 >= v3.8.0-rc.1, <= v3.8.0-rc.3
fixed: v2.11.64, v3.7.20, v3.8.0
class: mTLS bypass (host normalisation mismatch)
relevance: low
summary: "Trailing-dot host names evade TLS-option conflict detection, letting a router serve an mTLS-protected host without client certs"
---

# GHSA-9657-c2gv-wjpj: Trailing-dot hosts evade TLS-option conflict detection

## What happened
The Host and HostSNI matchers treated example.com. and example.com as the same host, but TLS-option conflict detection compared them as different. A router whose rule used the trailing-dot form could serve a host another router protected with client-certificate options, without a conflict being raised even under core.strictTLSOptions. Anyone able to define a router, such as a tenant on shared Traefik, could bypass the protected host's client-certificate requirement. This is a gap in earlier fixes for TLS-option conflicts.

## Relevance to nauth
nauth does not terminate TLS itself (src/server.rs serves a plain TcpListener; the scheme comes from site.url in src/config.rs) and has no client-certificate or per-host TLS options, so there is no analogue. On host matching generally: route() in src/server.rs compares Host/:authority to site.host with eq_ignore_ascii_case and no normalisation, so a trailing-dot host is refused with 400 rather than treated as equal; the comparison is consistent.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-9657-c2gv-wjpj
- https://github.com/advisories/GHSA-9657-c2gv-wjpj
- https://github.com/traefik/traefik/releases/tag/v2.11.64
- https://github.com/traefik/traefik/releases/tag/v3.7.20
- https://github.com/traefik/traefik/releases/tag/v3.8.0
