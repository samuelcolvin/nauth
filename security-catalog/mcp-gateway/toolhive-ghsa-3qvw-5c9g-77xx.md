---
id: GHSA-3qvw-5c9g-77xx
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-14
severity: medium
cvss: 6.5
affected: ">= 0.9.1, < 0.54.0"
fixed: "0.54.0"
class: race condition / crash
relevance: low
summary: "Parallel token requests crashed the embedded auth server with in-memory storage."
---

# GHSA-3qvw-5c9g-77xx: Parallel token requests crash ToolHive's embedded auth server when using in-memory storage

## What happened
The memory store returned live request objects rather than copies, so concurrent token requests raced and crashed the server.

## Relevance to nauth
Check nauth's directory and in-memory stores are safe under concurrent token requests (consume and update use versions).

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-3qvw-5c9g-77xx
