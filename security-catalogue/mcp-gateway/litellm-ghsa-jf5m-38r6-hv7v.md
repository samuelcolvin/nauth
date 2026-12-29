---
id: GHSA-jf5m-38r6-hv7v
project: LiteLLM
category: mcp-gateway
published: 2026-12-16
severity: high
cvss: 8.1
affected: litellm < 1.108.32; litellm >= 1.109.0, < 1.112.8; litellm >= 1.113.0rc1, < 1.113.6; litellm >= 1.114.0.dev1, < 1.114.0
fixed: litellm 1.108.32; litellm 1.112.8; litellm 1.113.6; litellm 1.114.0
class: authorization bypass
relevance: low
summary: "Responses API requests naming a toolset could call tools on MCP servers the key had not been granted."
---

# GHSA-jf5m-38r6-hv7v: Responses API requests that name a toolset can call tools on MCP servers the key was not granted

## What happened
Keys could be granted toolsets. When a /v1/responses request named a toolset, the proxy did not check that every MCP server in it was allowed for the key, so callers reached tools outside their grant.

## Relevance to nauth
nauth leaves tool authorization to the application. Low relevance.

## References
- https://github.com/BerriAI/litellm/security/advisories/GHSA-jf5m-38r6-hv7v
