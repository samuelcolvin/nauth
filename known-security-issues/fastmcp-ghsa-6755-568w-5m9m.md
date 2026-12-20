---
id: GHSA-6755-568w-5m9m
project: FastMCP
category: mcp-oauth-jwt
published: 2026-12-15
severity: medium
cvss: unknown
affected: fastmcp >= 4.0.0a1, < 4.2.10; fastmcp-slim >= 4.0.0a1, < 4.2.10
fixed: fastmcp 4.2.10; fastmcp-slim 4.2.10
class: other
relevance: low
summary: "Snake-case request_state in wire params bypasses RequestStateBoundary AES-GCM sealing in Context._input_response_params"
---

# GHSA-6755-568w-5m9m: Snake-case request_state in wire params bypasses RequestStateBoundary AES-GCM sealing in Context._input_response_params

## What happened
The FastMCP advisory "Snake-case request_state in wire params bypasses RequestStateBoundary AES-GCM sealing in Context._input_response_params" was published on 2026-12-15. Context._input_response_params() in fastmcp_slim/fastmcp/server/context.py:388 reparses raw wire params via InputResponseRequestParams.model_validate(dict(params)) without by_name=False. Because RequestStateBoundary only verifies and unseals the camelCase wire key requestState (and mcp's ServerRunner validates wire requests with by_name=False), a client sending snake_case request_state in JSON-RPC params bypasses AES-256-GCM RequestStateBoundary verification completely and injects arbitrary client-chosen plaintext into ctx.request_state. Affected: fastmcp >= 4.0.0a1, < 4.2.10; fastmcp-slim >= 4.0.0a1, < 4.2.10. Fixed: fastmcp 4.2.10; fastmcp-slim 4.2.10.

## Relevance to nauth
No matching code path in nauth was identified; recorded for completeness of the MCP/OAuth ecosystem review.

## References
- https://github.com/advisories/GHSA-6755-568w-5m9m
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-6755-568w-5m9m
