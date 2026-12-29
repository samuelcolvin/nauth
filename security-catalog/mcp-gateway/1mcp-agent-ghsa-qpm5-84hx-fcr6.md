---
id: GHSA-qpm5-84hx-fcr6
project: 1MCP agent
category: mcp-gateway
published: 2026-11-25
severity: high
cvss: 8.1
affected: "<= 0.40.1"
fixed: "0.40.2"
class: authorization bypass
relevance: low
summary: "OAuth tag grants did not restrict backend access on streamable HTTP and SSE when no server selection was given."
---

# GHSA-qpm5-84hx-fcr6: OAuth tag grants did not restrict backend access on Streamable HTTP and SSE

## What happened
A client whose grant was limited to certain tags could reach backends outside the grant when it did not name a server.

## Relevance to nauth
nauth has no tag-scoped grants. Low relevance.

## References
- https://github.com/1mcp-app/agent/security/advisories/GHSA-qpm5-84hx-fcr6
