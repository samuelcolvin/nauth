---
id: GHSA-4h4x-wccp-crrx
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-11-20
severity: medium
cvss: 4.7
affected: ">= 0.15.0, <= 0.28.1"
fixed: "0.28.2"
class: open redirect
relevance: medium
summary: "The trailing-slash redirect turned /%2Fevil.example/ into a redirect to another site."
---

# GHSA-4h4x-wccp-crrx: Open redirect in the Obot UI's trailing-slash handling

## What happened
Obot redirected any path ending in a slash to the same path without it. A crafted path such as /%2Fevil.example/ produced a Location starting with //, which browsers treat as another host.

## Relevance to nauth
Check nauth emits no redirect built from the request path or a return-to parameter that could start with // or /\ (src/gateway/login.rs return-to handling, src/gateway/auth.rs sign-in redirect). The MCP Registry had the same bug (GHSA-v8vw-gw5j-w7m6).

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-4h4x-wccp-crrx
