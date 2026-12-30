---
id: GHSA-f64h-g64j-27jg
project: Higress
category: mcp-gateway
published: 2026-11-30
severity: critical
cvss: 9.1
affected: "<= 2.0.3"
fixed: "2.0.4"
class: auth bypass
relevance: medium
summary: "The ext-auth plugin with with_request_body enabled could forward requests without an authorization decision when Content-Type or Content-Encoding was manipulated."
---

# GHSA-f64h-g64j-27jg: ext-auth 在 with_request_body=true 时可通过 Content-Type / Content-Encoding 绕过鉴权

## What happened
When the plugin needed the request body for the external authorizer, certain Content-Type or Content-Encoding values caused it to skip calling the authorizer, and the request was forwarded upstream unauthenticated. Fixed in plugin 2.0.4 shipped with Higress 2.2.6.

## Relevance to nauth
nauth's authentication depends only on headers and cookies, never the body, so body encoding cannot bypass it. Make sure every unusual-request path (unknown content type, upgrade, HTTP/2 without content-length) still goes through src/gateway/auth.rs before forwarding.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-f64h-g64j-27jg
