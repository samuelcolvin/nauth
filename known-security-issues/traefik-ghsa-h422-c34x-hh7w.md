---
id: GHSA-h422-c34x-hh7w
project: traefik
category: proxy-webserver
published: 2026-12-09
severity: high
cvss: 7
affected: v2 >= v2.11.50, <= v2.11.64; v3 >= v3.7.5, <= v3.7.20; v3 >= v3.8.0-rc.1, <= v3.8.0
fixed: v2.11.65, v3.7.21, v3.8.1
class: mTLS bypass (shared mutable config)
relevance: low
summary: "Routers inheriting entrypoint TLS share one config object, so another provider's same-named TLS option can replace an mTLS option"
---

# GHSA-h422-c34x-hh7w: Entrypoint TLS options are shared by pointer across routers, so another provider's same-named option can replace an mTLS option

## What happened
All HTTP routers inheriting an entry point's TLS settings shared a single configuration object, and resolving each router's TLS options wrote the provider-qualified name into it. With an unqualified options name defined by two providers, the last router processed decided the options for all, so a host meant to require client certificates could be served with the other provider's options and reached without a certificate. The outcome depended on processing order. Introduced by the TLS-options rework in v2.11.50, v3.6.21 and v3.7.5.

## Relevance to nauth
nauth does not terminate TLS itself (src/server.rs serves a plain TcpListener; the scheme comes from site.url in src/config.rs) and has no client-certificate or per-host TLS options, so there is no analogue.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-h422-c34x-hh7w
- https://github.com/advisories/GHSA-h422-c34x-hh7w
- https://github.com/traefik/traefik/releases/tag/v2.11.65
- https://github.com/traefik/traefik/releases/tag/v3.7.21
- https://github.com/traefik/traefik/releases/tag/v3.8.1
