---
id: GHSA-9c8h-62wc-j78p
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-12-09
severity: critical
cvss: 9
affected: >= 0.8.0, <= 0.28.2
fixed: 0.29.0
class: stored XSS
relevance: low
summary: "Crafted MCP server and tool descriptions got past the Markdown sanitizer and ran script for anyone viewing them."
---

# GHSA-9c8h-62wc-j78p: MCP server and tool descriptions could run script in the browser of anyone who viewed them

## What happened
Obot rendered server and tool descriptions as Markdown; a crafted description bypassed its HTML sanitizer and executed JavaScript in the browser of any user who opened that server page.

## Relevance to nauth
nauth shows client-supplied client_name and client_uri on the consent page. Check they are escaped, not rendered as Markdown or HTML, and that client_uri cannot be a javascript: link.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-9c8h-62wc-j78p
