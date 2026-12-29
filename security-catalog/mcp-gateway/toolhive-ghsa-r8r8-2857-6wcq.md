---
id: GHSA-r8r8-2857-6wcq
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-08
severity: medium
cvss: unknown
affected: "<= 0.77.0"
fixed: "0.78.0"
class: credential leak to server-chosen token endpoint
relevance: low
summary: "A static OAuth client secret was sent to a token endpoint chosen by the remote server."
---

# GHSA-r8r8-2857-6wcq: Static OAuth client secret is sent to a token endpoint the remote server chooses

## What happened
With a client id and secret but no issuer configured, ToolHive used endpoints from discovery that the remote MCP server controlled, so it could receive the secret.

## Relevance to nauth
Client-side issue. Not applicable.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-r8r8-2857-6wcq
