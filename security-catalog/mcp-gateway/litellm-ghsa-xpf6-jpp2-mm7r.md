---
id: GHSA-xpf6-jpp2-mm7r
project: LiteLLM
category: mcp-gateway
published: 2026-11-23
severity: medium
cvss: 4.9
affected: "<1.84.0"
fixed: "1.84.0"
class: credentials in logs
relevance: medium
summary: "With prompt logging on, raw request headers including Authorization and Cookie were stored in spend logs."
---

# GHSA-xpf6-jpp2-mm7r: Request headers, including Authorization and Cookie, stored in spend logs when prompt logging is enabled

## What happened
The proxy saved each request's headers to the database, so virtual keys, bearer tokens and cookies ended up readable by anyone with log access.

## Relevance to nauth
Check nauth's tracing spans and request logs (src/telemetry.rs, src/server.rs) never record Authorization, Cookie, the auth query parameter or Nauth-Jwt-Assertion.

## References
- https://github.com/BerriAI/litellm/security/advisories/GHSA-xpf6-jpp2-mm7r
