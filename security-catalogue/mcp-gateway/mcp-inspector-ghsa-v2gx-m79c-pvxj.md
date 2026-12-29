---
id: GHSA-v2gx-m79c-pvxj
project: MCP Inspector
category: mcp-gateway
published: 2026-11-27
severity: low
cvss: 3.7
affected: "@modelcontextprotocol/inspector >= 2.0.0, <= 2.16.0; @modelcontextprotocol/inspector <= 1.0.6; @modelcontextprotocol/inspector-server <= 1.0.6"
fixed: "@modelcontextprotocol/inspector 2.17.0; @modelcontextprotocol/inspector 1.0.7; @modelcontextprotocol/inspector-server 1.0.7"
class: SSRF guard gap (NAT64)
relevance: low
summary: "The OAuth destination guard did not block the NAT64 prefix 64:ff9b::/96, allowing access to cloud metadata through NAT64."
---

# GHSA-v2gx-m79c-pvxj: OAuth destination guard does not recognize the NAT64 well-known prefix (64:ff9b::/96), letting a malicious MCP server reach cloud metadata on NAT64/DNS64 egress

## What happened
The Inspector blocked link-local and metadata IPv4 addresses and their IPv4-mapped forms but not RFC 6052 NAT64 addresses, so on NAT64 networks a malicious server could reach metadata endpoints.

## Relevance to nauth
nauth makes no requests to user-supplied hosts. Not applicable.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-v2gx-m79c-pvxj
