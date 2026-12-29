---
id: GHSA-76mr-h444-pcqq
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-09-29
severity: medium
cvss: 5.3
affected: "<=1.1.0"
fixed: "1.1.0"
class: denial of service
relevance: low
summary: "Missing nil checks on session lookups crashed the MCP handlers."
---

# GHSA-76mr-h444-pcqq: Missing nil session-entry checks cause ExtProc crash / Denial of Service in MCP handlers

## What happened
Two MCP handlers used the result of a session lookup without checking for nil, so a request naming an unknown backend or uninitialised session crashed the processor.

## Relevance to nauth
nauth keeps no MCP session state. Not applicable.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-76mr-h444-pcqq
