---
id: GHSA-29xf-gpc8-j9v3
project: MCP Inspector
category: mcp-gateway
published: 2026-12-11
severity: medium
cvss: 5.3
affected: ">= 2.0.0, <= 2.18.0"
fixed: "2.19.0"
class: credential forwarding / plaintext / unpinned discovery
relevance: low
summary: "Enterprise Managed Authorization (SEP-990) code forwarded credentials across redirects, accepted plain HTTP and did not pin authorization server discovery."
---

# GHSA-29xf-gpc8-j9v3: Cross-Origin Redirect Credential Forwarding, Plaintext HTTP Acceptance, and Unpinned Resource AS Discovery in Enterprise Managed Authorization (EMA / SEP-990)

## What happened
The Inspector's implementation of the enterprise managed authorization flow forwarded credentials on cross-origin redirects, accepted http endpoints and trusted resource-advertised authorization servers without pinning.

## Relevance to nauth
Client/developer-tool issue; nauth is the server side. If nauth adds SEP-990 (ID-JAG) support, require HTTPS, refuse redirects and pin trusted issuers.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-29xf-gpc8-j9v3
