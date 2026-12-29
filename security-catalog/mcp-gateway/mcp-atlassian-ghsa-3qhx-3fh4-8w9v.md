---
id: GHSA-3qhx-3fh4-8w9v
project: mcp-atlassian (remote MCP server)
category: mcp-gateway
published: 2026-11-08
severity: medium
cvss: unknown
affected: "< 0.24.1"
fixed: "0.24.1"
class: credential leak via redirect / off-origin URLs
relevance: low
summary: "Attachment retrieval could send service credentials to off-origin URLs and across redirects."
---

# GHSA-3qhx-3fh4-8w9v: Attachment retrieval can forward service credentials to off-origin URLs and custom headers across redirects

## What happened
Attachment URLs and redirects were followed with the configured Atlassian credentials attached, even when the destination was another host.

## Relevance to nauth
nauth's outbound client does not follow redirects (src/tls.rs). No action needed.

## References
- https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-3qhx-3fh4-8w9v
