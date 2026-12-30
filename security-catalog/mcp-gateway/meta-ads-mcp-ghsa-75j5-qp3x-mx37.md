---
id: GHSA-75j5-qp3x-mx37
project: Meta Ads MCP
category: mcp-gateway
published: 2026-09-22
severity: medium
cvss: 6.9
affected: "<= 1.0.123"
fixed: "1.0.124"
class: OAuth callback weaknesses
relevance: low
summary: "The local OAuth callback server had reflected XSS, an unauthenticated /token endpoint, no CSRF state and a predictable port."
---

# GHSA-75j5-qp3x-mx37: OAuth callback server: reflected XSS (`error` param) + unauthenticated `/token` disclosure + no CSRF `state` + predictable port → Meta credential / auth-code theft from a malicious web page

## What happened
During sign-in the client ran a callback server on localhost:8080. A malicious page could exploit the missing state, read the token endpoint and inject script, stealing Meta credentials or auth codes.

## Relevance to nauth
Client-side issue; reinforces that nauth must always require state and PKCE (it requires PKCE S256 for dynamic clients in src/gateway/oauth.rs).

## References
- https://github.com/pipeboard-co/meta-ads-mcp/security/advisories/GHSA-75j5-qp3x-mx37
