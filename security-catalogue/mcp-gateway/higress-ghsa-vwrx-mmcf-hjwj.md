---
id: GHSA-vwrx-mmcf-hjwj
project: Higress
category: mcp-gateway
published: 2026-11-06
severity: high
cvss: unknown
affected: ">= 2.1.7, <= 2.2.4"
fixed: "2.2.5"
class: auth bypass (fail-open config)
relevance: low
summary: "hmac-auth-apisix skipped authentication on routes with an empty allow list when global_auth was unset."
---

# GHSA-vwrx-mmcf-hjwj: hmac-auth-apisix skips authentication on an attached route or domain with an empty allow list when global_auth is unset or false

## What happened
If a route or domain attached the plugin with an empty allow list and global authentication off, the plugin let every request through, so callers needed no credentials.

## Relevance to nauth
nauth has no per-route opt-in auth; everything not configured as public requires a credential. Low relevance.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-vwrx-mmcf-hjwj
