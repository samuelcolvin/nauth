---
id: GHSA-63x8-837c-hf82
project: mcp-hub
category: mcp-gateway
published: 2026-12-17
severity: high
cvss: 8.3
affected: ">= 1.0.0, <= 4.2.1"
fixed: "5.0.0"
class: DNS rebinding
relevance: low
summary: "HTTP and SSE endpoints lacked Host and Origin checks and authentication, so any website could drive every proxied server."
---

# GHSA-63x8-837c-hf82: mcp-hub HTTP/SSE endpoints lack Host/Origin validation and authentication — DNS rebinding lets any website drive every proxied MCP server (even when bound to localhost)

## What happened
The aggregated MCP endpoint and management routes performed no checks, so even when bound to localhost a rebinding page could use all downstream servers.

## Relevance to nauth
nauth validates Host. No action needed.

## References
- https://github.com/ravitemer/mcp-hub/security/advisories/GHSA-63x8-837c-hf82
