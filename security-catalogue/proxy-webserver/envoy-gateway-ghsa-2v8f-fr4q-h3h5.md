---
id: GHSA-2v8f-fr4q-h3h5
project: Envoy Gateway
category: proxy-webserver
published: 2026-12-16
severity: high
cvss: 8.9
affected: ">= 1.7.0, < 1.9.5; >= 1.10.0, < 1.10.1"
fixed: 1.9.5, 1.10.1
class: SSRF / RBAC bypass (duplicate header)
relevance: medium
summary: "Sending the host-rewrite header twice made the loopback deny rule see a comma-joined value while the rewrite used only the first, routing to the Envoy admin interface"
---

# GHSA-2v8f-fr4q-h3h5: DFP loopback RBAC bypass via duplicated host-rewrite header

## What happened
The loopback deny rule for dynamic forward proxy routes matched the host-rewrite header through an input that sees duplicate headers joined with commas, for example 127.0.0.1:19000,127.0.0.1:19000. That joined value matched no anchored pattern, but the rewrite action used only the first value, so the request reached the admin interface.

## Relevance to nauth
The bug class is two components reading a repeated header differently. nauth's requested_host() in src/server.rs takes the URI authority or the first Host value with HeaderMap::get; check that a request with two Host headers (or both :authority and a different Host over HTTP/2) is refused or that the same value is used everywhere, including what headers.rs forwards upstream. headers.rs session_cookie already returns None for a duplicated session cookie.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-2v8f-fr4q-h3h5
