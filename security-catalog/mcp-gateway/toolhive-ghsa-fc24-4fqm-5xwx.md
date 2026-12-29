---
id: GHSA-fc24-4fqm-5xwx
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-03
severity: medium
cvss: 4.2
affected: "< 0.74.0"
fixed: "0.74.0"
class: authorization bypass (parser differential)
relevance: low
summary: "Bodies decoded differently by the backend (charset, Content-Encoding) bypassed ToolHive's MCP authorization."
---

# GHSA-fc24-4fqm-5xwx: Authorization bypass when a backend decodes an MCP request body differently from ToolHive

## What happened
ToolHive read every POST body as UTF-8 JSON, ignoring charset and Content-Encoding, while backends honoured them, so a request could be authorized as one method and executed as another.

## Relevance to nauth
nauth does not authorize based on bodies. Not applicable.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-fc24-4fqm-5xwx
