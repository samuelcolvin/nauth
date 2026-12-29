---
id: GHSA-6g2v-78xr-8523
project: mcp-atlassian (remote MCP server)
category: mcp-gateway
published: 2026-11-23
severity: low
cvss: 3.1
affected: "<= 0.24.7"
fixed: "0.24.8"
class: session not bound to caller
relevance: medium
summary: "SSE and streamable HTTP session ids were not bound to the credential that opened them, and OAuth proxy login state was unbounded."
---

# GHSA-6g2v-78xr-8523: Transport sessions not bound to the caller, and unbounded OAuth proxy login state

## What happened
Another authenticated caller who learned a session id could end the session or send messages into it, and pending OAuth proxy logins were stored without limits.

## Relevance to nauth
nauth does not manage MCP sessions, but because it authenticates every request and signs a JWT with sub, the application can bind Mcp-Session-Id to sub. nauth's pending sign-in state is held in a sealed cookie rather than server-side, so it cannot be exhausted. Worth documenting session binding for upstreams.

## References
- https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-6g2v-78xr-8523
