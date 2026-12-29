---
id: GHSA-hqg7-qjgg-q779
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-09-22
severity: high
cvss: 7.1
affected: ">= 0.2.0, < 0.51.0"
fixed: "0.51.0"
class: session hijack
relevance: medium
summary: "MCP sessions were not bound to the authenticated principal, so users could reuse and terminate others' sessions."
---

# GHSA-hqg7-qjgg-q779: MCP sessions are not bound to authenticated principals across ToolHive proxies

## What happened
Any authenticated user with another user's session id could send requests on it or delete it.

## Relevance to nauth
nauth keeps no MCP session state; it forwards Mcp-Session-Id and a per-request JWT with sub, so the upstream can bind sessions. Worth documenting.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-hqg7-qjgg-q779
