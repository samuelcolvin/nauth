---
id: GHSA-mhwm-p596-p7q4
project: FastMCP
category: mcp-gateway
published: 2026-10-16
severity: high
cvss: 8.1
affected: fastmcp >= 3.0.0b1, < 3.4.8; fastmcp >= 4.0.0a1, < 4.0.11
fixed: fastmcp 3.4.8; fastmcp 4.0.11
class: authorization bypass
relevance: low
summary: "ToolInjectionMiddleware bypassed per-tool authorization."
---

# GHSA-mhwm-p596-p7q4: ToolInjectionMiddleware Bypasses Per-Tool Authorization

## What happened
Tools injected through the middleware were not resolved through the provider path that checks Tool.auth, so their scope requirements were skipped.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-mhwm-p596-p7q4
