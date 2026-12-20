---
id: GHSA-w8vq-gj3v-h664
project: IBM ContextForge MCP Gateway
category: mcp-oauth-jwt
published: 2026-09-02
severity: medium
cvss: 6.4
affected: mcp-contextforge-gateway < v1.0.8
fixed: mcp-contextforge-gateway v1.0.8
class: dynamic client registration
relevance: high
summary: "Scoped admin OAuth DCR endpoints ignore token_teams restrictions and expose global registered clients"
---

# GHSA-w8vq-gj3v-h664: Scoped admin OAuth DCR endpoints ignore token_teams restrictions and expose global registered clients

## What happened
The IBM ContextForge MCP Gateway advisory "Scoped admin OAuth DCR endpoints ignore token_teams restrictions and expose global registered clients" was published on 2026-09-02. get_current_user_with_permissions() propagates token_teams into the authenticated user context, and other sensitive admin endpoints explicitly reject narrowed admin sessions when token_teams is not None. However, the OAuth DCR management endpoints only call _require_admin_user(), which checks is_admin but ignores token_teams. As a result, a scoped admin token appears able to list, retrieve, and delete global RegisteredOAuthClient records outside its allowed team scope. Affected: mcp-contextforge-gateway < v1.0.8. Fixed: mcp-contextforge-gateway v1.0.8.

## Relevance to nauth
src/oauth.rs register() is open (rate limited and capped by limits.registered_clients), always issues public clients with no secret, and only allows authorization_code and refresh_token grants. It keeps client_uri and logo_uri (up to 500 characters) without checking their scheme; they are not shown on the consent page today, but validate them as https URLs before any page or admin view renders them.

## References
- https://github.com/advisories/GHSA-w8vq-gj3v-h664
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-w8vq-gj3v-h664
