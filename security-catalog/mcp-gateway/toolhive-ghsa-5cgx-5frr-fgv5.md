---
id: GHSA-5cgx-5frr-fgv5
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-19
severity: medium
cvss: 4.2
affected: ">= 0.1.3, < 0.55.0"
fixed: "0.55.0"
class: response confusion
relevance: medium
summary: "Concurrent requests with the same JSON-RPC id swapped responses and skipped the list filter."
---

# GHSA-5cgx-5frr-fgv5: Concurrent requests with the same JSON-RPC id swap responses and skip the list filter

## What happened
The streamable HTTP proxy matched backend responses to waiting requests by the client-chosen id, so two concurrent requests with the same id could receive each other's responses.

## Relevance to nauth
nauth does not demultiplex JSON-RPC; each HTTP request has its own upstream request and response. No action needed.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-5cgx-5frr-fgv5
