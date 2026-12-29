---
id: GHSA-hjwh-xvfw-qrwj
project: mcp-searxng
category: unauthenticated-requests
published: 2026-08-19
severity: medium
cvss: 5.5 CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
affected: mcp-searxng < 1.12.0
fixed: "1.12.0"
class: refusal reveals reason
relevance: medium
summary: "The configured URL, including username and password, is sent to MCP clients in a log notification and in a configuration error."
---

# GHSA-hjwh-xvfw-qrwj: SEARXNG_URL with Basic credentials returned in MCP log notifications and errors

## What happened
In STDIO mode the server sends the complete SEARXNG_URL, with embedded Basic credentials, to the client in a notifications/message log entry. When URL validation fails, the same URL is included in the error returned over JSON-RPC.

Mechanism: The JSON-RPC error response and the MCP logging notification.

## Relevance to nauth
Every 401 from nauth's proxy has the same body, `pages.unauthorized_message`, whether the credential is absent, expired, revoked, of the wrong kind or for an inactive person. The `WWW-Authenticate` challenge adds `error="invalid_token"` when a credential was presented, as RFC 6750 asks, which tells the caller only what it already knows. Checked on a running nauth on the `unauthorized-text` branch (pull request 36) at commit 4390f23, by the test `unauthorized_text_from_config`. A 400 does say what is wrong with a path, which is not a credential. The log has the reason.

## References
- https://github.com/advisories/GHSA-hjwh-xvfw-qrwj
- https://github.com/ihor-sokoliuk/mcp-searxng/security/advisories/GHSA-hjwh-xvfw-qrwj
- https://github.com/ihor-sokoliuk/mcp-searxng/releases/tag/v1.12.0
