---
id: GHSA-ph8c-hp5f-jr6w
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-11-06
severity: low
cvss: 2.3
affected: "= 1.2.0"
fixed: "1.2.1"
class: authorization bypass
relevance: low
summary: "A prompt hidden by promptSelector could still be fetched with a direct prompts/get."
---

# GHSA-ph8c-hp5f-jr6w: Agent Router promptSelector exclusion bypassed by direct prompts/get

## What happened
The exclusion removed prompts from prompts/list but was not enforced on prompts/get, so clients that knew the name could still retrieve an excluded prompt.

## Relevance to nauth
nauth does not filter MCP methods. Not applicable.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-ph8c-hp5f-jr6w
