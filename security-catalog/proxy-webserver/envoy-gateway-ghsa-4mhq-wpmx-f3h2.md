---
id: GHSA-4mhq-wpmx-f3h2
project: Envoy Gateway
category: proxy-webserver
published: 2026-12-16
severity: high
cvss: 8.9
affected: ">= 1.7.0, < 1.9.5; >= 1.10.0, < 1.10.1"
fixed: 1.9.5, 1.10.1
class: SSRF / RBAC bypass (host case, trailing dot)
relevance: medium
summary: "The loopback deny rules for DynamicResolver HTTP routes were case-sensitive and ignored a trailing dot, so LOCALHOST or localhost. reached the Envoy admin interface"
---

# GHSA-4mhq-wpmx-f3h2: DFP loopback RBAC bypass via case variation or trailing dot in hostname

## What happened
Envoy Gateway attached a per-route RBAC filter to dynamic forward proxy routes to deny loopback authority values, but the regex patterns were case-sensitive and did not allow for a trailing DNS dot. Sending LOCALHOST, Localhost or localhost. as the host-rewrite header bypassed the deny list and reached loopback services such as the admin API. The SNI-based path handled these forms correctly.

## Relevance to nauth
nauth never chooses a destination from the client's Host; it forwards only to its configured upstream (src/gateway/proxy.rs, src/upstream.rs). Its host check in src/server.rs is case-insensitive and rejects a trailing dot. The lesson for nauth is that any host comparison must normalize case and trailing dots consistently with whatever resolves the name.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-4mhq-wpmx-f3h2
