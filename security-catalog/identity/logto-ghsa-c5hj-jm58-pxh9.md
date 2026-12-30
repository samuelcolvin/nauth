---
id: GHSA-c5hj-jm58-pxh9
project: Logto
category: identity
published: 2026-11-09
severity: medium
cvss: 6.5
affected: "<= 1.45.0"
fixed: "1.46.0"
class: token leak
relevance: medium
summary: "Logto Account API let third-party OAuth apps fetch a user's stored upstream social/SSO provider access tokens."
---

# GHSA-c5hj-jm58-pxh9: Third-party OAuth app can steal a user's live upstream social/SSO provider access tokens via the Account API (missing assertFirstPartyClient on the third-party-token endpoints)

## What happened
The Account API endpoints that return stored provider tokens lacked the first-party-client check that the other Account API routes had. A third-party application a user had authorized could call them and receive the user's live tokens for the upstream social or SSO provider. Fixed in 1.46.0 by rejecting third-party access tokens there.

## Relevance to nauth
nauth does not store provider tokens. The analogous boundary is between MCP client tokens issued by src/gateway/oauth.rs and nauth's own admin API: admin tokens have a kind of their own (`Kind::Admin`), which src/gateway/auth.rs refuses at the proxy, and src/admin/api.rs accepts no other, so never a DCR client's access token.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-c5hj-jm58-pxh9
