---
id: GHSA-5gx6-2mh3-32v4
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-09-27
severity: high
cvss: 7.5
affected: 0.4.0 to 0.7.0
fixed: "1.0.0"
class: denial of service
relevance: low
summary: "An unguarded tool call id dereference crashed the external processor."
---

# GHSA-5gx6-2mh3-32v4: Unguarded *ToolCall.ID dereference crashes extproc process

## What happened
Requests translated for some backends dereferenced an optional tool call id without a nil check, so a crafted request crashed the processor.

## Relevance to nauth
nauth does not translate LLM requests. Not applicable.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-5gx6-2mh3-32v4
