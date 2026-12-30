---
id: GHSA-5w8q-mmhc-55fp
project: mcp-atlassian (remote MCP server)
category: mcp-gateway
published: 2026-11-08
severity: medium
cvss: 6.8
affected: "< 0.24.1"
fixed: "0.24.1"
class: OAuth callback hijack
relevance: low
summary: "The OAuth setup callback listener bound to 0.0.0.0, letting network attackers hijack the callback."
---

# GHSA-5w8q-mmhc-55fp: mcp-atlassian OAuth Setup Callback Listens on 0.0.0.0 Enabling Remote Callback Hijacking

## What happened
The local OAuth callback server listened on all interfaces, so another host on the network could deliver a forged callback or race the real one.

## Relevance to nauth
Client-side tool issue. nauth's redirect_uri rules allow http only for loopback hosts (redirect_uri_ok in src/gateway/oauth.rs), matching RFC 8252.

## References
- https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-5w8q-mmhc-55fp
