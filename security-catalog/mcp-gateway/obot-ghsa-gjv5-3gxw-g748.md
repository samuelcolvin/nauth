---
id: GHSA-gjv5-3gxw-g748
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-11-20
severity: high
cvss: 8.7
affected: ">= 0.8.0, <= 0.28.1"
fixed: "0.28.2"
class: OAuth login CSRF / session fixation
relevance: high
summary: "A user could capture another user's upstream MCP OAuth sign-in because the flow was not bound to the user who started it."
---

# GHSA-gjv5-3gxw-g748: A user could capture another user's MCP server OAuth sign-in

## What happened
When signing a user into an OAuth-protected remote MCP server, Obot stored the resulting token for the user who started the flow without checking the same user finished it. An attacker could start a flow and get a victim to complete it, attaching the victim's upstream account to the attacker.

## Relevance to nauth
Relevant to nauth's Google and GitHub login: the state must be bound to the browser that started it (a cookie), not only to the state value. src/gateway/login.rs keeps sign-in state in a __Host-nauth cookie with the PKCE verifier; check the callback rejects a state not matching that cookie. The consent step binds to session_id and user_id (src/gateway/oauth.rs line ~417), which is correct.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-gjv5-3gxw-g748
