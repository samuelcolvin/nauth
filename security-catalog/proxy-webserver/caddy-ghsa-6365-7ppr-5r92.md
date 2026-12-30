---
id: GHSA-6365-7ppr-5r92
project: Caddy
category: proxy-webserver
published: 2026-07-10
severity: medium
cvss: unknown
affected: "< 2.11.5"
fixed: "2.11.5"
class: connection reuse confusion
relevance: low
summary: "With forward_auth and reverse_proxy in one handler, Caddy sometimes sent the auth subrequest over the upstream's connection"
---

# GHSA-6365-7ppr-5r92: Connection created for the wrong upstream for forward_auth + reverse_proxy

## What happened
A regression (commit 8aca108) made Caddy occasionally send the forward_auth subrequest on a pooled connection belonging to the reverse_proxy upstream, so the request went to the wrong server and returned spurious 404s. It was a race visible only in packet captures. Fixed in 2.11.5.

## Relevance to nauth
nauth does its auth checks in process (src/gateway/auth.rs) with no auth subrequest, and uses one hyper Client keyed by authority for upstreams (src/gateway/proxy.rs). Low.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-6365-7ppr-5r92
- https://github.com/advisories/GHSA-6365-7ppr-5r92
