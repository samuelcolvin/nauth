---
id: GHSA-qx98-vrcc-c5w9
project: mcp-atlassian (remote MCP server)
category: mcp-gateway
published: 2026-11-16
severity: medium
cvss: unknown
affected: "< 0.24.5"
fixed: "0.24.5"
class: DNS rebinding
relevance: low
summary: "HTTP transports did not check Host and Origin while answering unauthenticated requests with the operator's credentials."
---

# GHSA-qx98-vrcc-c5w9: HTTP transports did not check Host and Origin while serving the operator's credentials

## What happened
With global credential fallback enabled, requests without credentials were served using the operator's Atlassian account, and without Host or Origin checks a web page could reach a local server through DNS rebinding.

## Relevance to nauth
nauth checks Host on every request and never falls back to an operator identity. No action needed.

## References
- https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-qx98-vrcc-c5w9
