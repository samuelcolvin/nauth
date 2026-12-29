---
id: GHSA-89qx-gch8-6rcw
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-11-20
severity: medium
cvss: 6.3
affected: ">= 0.12.0, <= 0.28.1"
fixed: "0.28.2"
class: SSRF / credential leak
relevance: low
summary: "User-supplied URL template values could redirect a remote MCP server entry to another host and expose admin-set header values."
---

# GHSA-89qx-gch8-6rcw: URL template values can redirect a remote MCP server and expose its admin-set header values

## What happened
Values substituted into a catalog entry's URL template were not checked to keep the intended host, so a user could point the entry at their own server and receive the static headers, often API keys, the admin configured.

## Relevance to nauth
nauth does not build upstream URLs from user input. Not applicable.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-89qx-gch8-6rcw
