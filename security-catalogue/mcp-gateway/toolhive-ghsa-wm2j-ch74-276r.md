---
id: GHSA-wm2j-ch74-276r
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-09-22
severity: high
cvss: 7.1
affected: ">= 0.0.3, < 0.51.1"
fixed: "0.51.1"
class: response broadcast across sessions
relevance: high
summary: "The legacy HTTP+SSE proxy broadcast backend JSON-RPC responses to every connected session."
---

# GHSA-wm2j-ch74-276r: Legacy HTTP+SSE proxy broadcasts and confuses JSON-RPC responses across authenticated sessions

## What happened
Responses from the backend were sent to all SSE clients and matched by id, so one user could receive another user's results.

## Relevance to nauth
nauth proxies each SSE connection to its own upstream connection and does not multiplex. No action needed, but this is why nauth should never share upstream connections across users for streaming.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-wm2j-ch74-276r
