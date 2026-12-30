---
id: GHSA-g7gq-2r4g-3qw8
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-07
severity: high
cvss: 7.1
affected: ">= 0.13.0, < 0.51.4"
fixed: "0.51.4"
class: policy bypass via Content-Type
relevance: medium
summary: "Webhook and rate-limit middlewares were skipped for POSTs with a non-JSON Content-Type."
---

# GHSA-g7gq-2r4g-3qw8: Webhook and rate-limit middlewares are bypassed by a POST with a non-JSON Content-Type

## What happened
Middlewares ran only on requests the MCP parser had parsed; sending JSON with another content type skipped validating and mutating webhooks and the rate limiter, while the backend still processed it.

## Relevance to nauth
nauth's authentication does not depend on Content-Type. Check its rate limiting (src/gateway/oauth.rs register/token limits) applies regardless of content type.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-g7gq-2r4g-3qw8
