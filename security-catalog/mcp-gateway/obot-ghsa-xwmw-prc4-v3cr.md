---
id: GHSA-xwmw-prc4-v3cr
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-06-22
severity: high
cvss: 8.8
affected: "<= v0.22.1"
fixed: v0.23.0
class: DCR without consent / token theft
relevance: high
summary: "Anyone could register an OAuth client with an external redirect URI and the authorization flow auto-completed without consent."
---

# GHSA-xwmw-prc4-v3cr: OAuth Dynamic Client Registration Enables API Token Theft via Audience Confusion

## What happened
Obot's authorization server accepted dynamic client registration with any redirect URI and issued codes without a consent screen for signed-in users, so a link to the authorize endpoint sent the victim's token to the attacker. The token's audience also allowed use beyond the MCP server.

## Relevance to nauth
This is the main DCR risk for nauth. nauth shows a consent page with the client name and redirect host and requires a same-origin POST (src/gateway/oauth.rs), and tokens are bound to the site via resource_ok. Keep consent mandatory for every dynamic client and every authorization, with no remembered consent.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-xwmw-prc4-v3cr
