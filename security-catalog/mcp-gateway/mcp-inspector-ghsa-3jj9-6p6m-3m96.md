---
id: GHSA-3jj9-6p6m-3m96
project: MCP Inspector
category: mcp-gateway
published: 2026-12-11
severity: medium
cvss: 4.2
affected: ">= 2.5.0, <= 2.18.0"
fixed: "2.19.0"
class: token revocation skipped
relevance: low
summary: "Clearing OAuth state silently skipped token revocation in some configurations."
---

# GHSA-3jj9-6p6m-3m96: OAuth Clear silently skips token revocation when metadata is stored in discoveryState (v2.18.0)

## What happened
With revoke-on-clear enabled, metadata stored in a different place meant the revocation request was never sent, leaving server-side grants active while the UI suggested they were revoked.

## Relevance to nauth
nauth implements RFC 7009 revocation (revocation_endpoint in src/gateway/oauth.rs). Check revoking a refresh token also revokes its access tokens and family, so clients that revoke get the expected result.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-3jj9-6p6m-3m96
