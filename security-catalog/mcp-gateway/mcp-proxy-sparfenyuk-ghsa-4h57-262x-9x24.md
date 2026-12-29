---
id: GHSA-4h57-262x-9x24, CVE-2026-144950
project: mcp-proxy (sparfenyuk)
category: mcp-gateway
published: 2026-11-02
severity: medium
cvss: unknown
affected: ">=0.10.0,<0.13.3"
fixed: "0.13.3"
class: credentials in logs
relevance: medium
summary: "Routine diagnostics logged custom credential headers, URL userinfo and query values, and MCP session data."
---

# GHSA-4h57-262x-9x24: Routine transport diagnostics disclose credentials, query values and MCP session or payload data

## What happened
The custom client logged request headers at INFO and masked only a few well-known names, so other credential headers, URL userinfo, query strings and session ids appeared in logs. Aggregators track this as CVE-2026-144950.

## Relevance to nauth
Check nauth's logs and spans: the auth query parameter is a credential, so url.path is fine but full URLs with queries must not be logged before split_auth_param removes it.

## References
- https://github.com/sparfenyuk/mcp-proxy/security/advisories/GHSA-4h57-262x-9x24
- https://www.strix.ai/cve/CVE-2026-144950
