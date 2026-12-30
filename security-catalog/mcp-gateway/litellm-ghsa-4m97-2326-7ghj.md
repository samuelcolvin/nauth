---
id: GHSA-4m97-2326-7ghj
project: LiteLLM
category: mcp-gateway
published: 2026-12-16
severity: medium
cvss: 5.3
affected: litellm < 1.108.32; litellm >= 1.109.0, < 1.112.8; litellm >= 1.113.0rc1, < 1.113.6; litellm >= 1.114.0.dev1, < 1.114.0
fixed: litellm 1.108.32; litellm 1.112.8; litellm 1.113.6; litellm 1.114.0
class: information disclosure
relevance: low
summary: "The x-litellm-mcp-debug header disclosed upstream MCP server URLs to unauthorized callers."
---

# GHSA-4m97-2326-7ghj: x-litellm-mcp-debug header discloses the full upstream URL of MCP servers to unauthorized callers

## What happened
Any caller sending x-litellm-mcp-debug: true got diagnostic response headers including the full configured upstream URL, which can contain credentials or internal hostnames.

## Relevance to nauth
Check nauth adds no debug headers revealing the upstream address or internal state, and that upstream error pages do not leak it (src/gateway/proxy.rs error responses).

## References
- https://github.com/BerriAI/litellm/security/advisories/GHSA-4m97-2326-7ghj
