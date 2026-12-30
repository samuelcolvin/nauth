---
id: GHSA-cr93-4jfr-5pxr
project: 1MCP agent
category: mcp-gateway
published: 2026-11-18
severity: medium
cvss: unknown
affected: "@1mcp/agent >= 0.13.0, <= 0.39.8; @1mcp/agent >= 0.40.0-beta.0, <= 0.40.0-beta.2"
fixed: "@1mcp/agent 0.39.9; @1mcp/agent unknown"
class: consent bypass (self-approval)
relevance: high
summary: "Inbound OAuth clients could approve their own authorization requests."
---

# GHSA-cr93-4jfr-5pxr: Inbound OAuth clients could approve their own authorization requests

## What happened
The exposed OAuth server let the client itself complete the approval step, so any client could obtain access to configured MCP capabilities without a user consenting.

## Relevance to nauth
Directly relevant: nauth's consent approval requires a signed-in user's session cookie, a same-origin POST and a sealed request bound to that session and user (src/gateway/oauth.rs around lines 392-417). A client cannot approve without the user's browser. Keep that binding.

## References
- https://github.com/1mcp-app/agent/security/advisories/GHSA-cr93-4jfr-5pxr
