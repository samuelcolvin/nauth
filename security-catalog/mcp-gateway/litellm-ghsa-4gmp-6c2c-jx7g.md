---
id: GHSA-4gmp-6c2c-jx7g
project: LiteLLM
category: mcp-gateway
published: 2026-12-16
severity: high
cvss: 8.1
affected: litellm < 1.108.32; litellm >= 1.109.0, < 1.112.8; litellm >= 1.113.0rc1, < 1.113.6; litellm >= 1.114.0.dev1, < 1.114.0
fixed: litellm 1.108.32; litellm 1.112.8; litellm 1.113.6; litellm 1.114.0
class: auth bypass (token passthrough)
relevance: medium
summary: "Stdio MCP servers set to true_passthrough accepted tool calls without any authentication."
---

# GHSA-4gmp-6c2c-jx7g: Stdio MCP servers set to true_passthrough accept tool calls without authentication

## What happened
true_passthrough tells LiteLLM to skip its own authentication and forward the caller's token for the upstream to check. A stdio server has no way to check a token, so with this setting any caller could invoke its tools.

## Relevance to nauth
Shows the danger of delegating authentication to an upstream that cannot do it. nauth always authenticates itself and strips Authorization before forwarding (src/headers.rs), so there is no passthrough mode. No action needed.

## References
- https://github.com/BerriAI/litellm/security/advisories/GHSA-4gmp-6c2c-jx7g
