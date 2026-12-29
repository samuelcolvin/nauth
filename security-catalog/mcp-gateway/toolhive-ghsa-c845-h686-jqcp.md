---
id: GHSA-c845-h686-jqcp
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-14
severity: medium
cvss: 5.9
affected: ">= 0.0.1, <= 0.79.1"
fixed: "0.80.0"
class: pre-auth denial of service
relevance: low
summary: "OIDC token validation decoded bearer tokens of any size before checking them."
---

# GHSA-c845-h686-jqcp: Proxies and vMCP with OIDC authentication parse bearer tokens of any size before checking them

## What happened
JWT headers and claims were decoded into maps before signature checks, so huge tokens cost memory and CPU per request without authentication.

## Relevance to nauth
nauth's header size limit (limits.header_bytes in check_framing, src/server.rs) bounds bearer token size before parsing. No action needed.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-c845-h686-jqcp
