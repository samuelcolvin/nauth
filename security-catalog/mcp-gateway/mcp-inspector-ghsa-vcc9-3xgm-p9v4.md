---
id: GHSA-vcc9-3xgm-p9v4
project: MCP Inspector
category: mcp-gateway
published: 2026-10-21
severity: high
cvss: unknown
affected: ">= 2.0.0, <= 2.11.0"
fixed: "2.12.0"
class: DNS rebinding (incomplete fix)
relevance: low
summary: "The CVE-2025-49596 fix still allowed DNS rebinding to read the API token and stored OAuth tokens."
---

# GHSA-vcc9-3xgm-p9v4: Incomplete fix for CVE-2025-49596: DNS-rebinding info disclosure (API token + stored OAuth tokens) in MCP Inspector

## What happened
The Origin check added for CVE-2025-49596 did not stop requests whose Host was an attacker domain resolving to 127.0.0.1, so a rebinding page could read the proxy's token and stored OAuth tokens.

## Relevance to nauth
nauth validates Host on every request, which is the correct defence; Origin checks alone are not enough. No action needed.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-vcc9-3xgm-p9v4
