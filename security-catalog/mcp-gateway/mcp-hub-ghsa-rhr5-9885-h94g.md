---
id: GHSA-rhr5-9885-h94g
project: mcp-hub
category: mcp-gateway
published: 2026-12-17
severity: high
cvss: unknown
affected: ">= 3.1.0, <= 4.2.1"
fixed: "5.0.0"
class: reflected XSS in OAuth callback
relevance: medium
summary: "The OAuth callback page wrote the server_name parameter into HTML without escaping."
---

# GHSA-rhr5-9885-h94g: Script injection (reflected XSS) in the OAuth callback page via the server_name parameter

## What happened
GET /api/oauth/callback reflected a query parameter into an HTML response with no content type or nosniff header, so a crafted link ran script in the hub's origin.

## Relevance to nauth
Check nauth's login callback and OAuth error pages (src/gateway/login.rs, src/pages.rs) never reflect query parameters such as error or error_description unescaped, and set Content-Type and nosniff.

## References
- https://github.com/ravitemer/mcp-hub/security/advisories/GHSA-rhr5-9885-h94g
