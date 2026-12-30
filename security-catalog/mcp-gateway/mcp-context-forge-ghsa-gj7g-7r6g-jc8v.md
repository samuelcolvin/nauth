---
id: GHSA-gj7g-7r6g-jc8v, GHSA-w8vq-gj3v-h664
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-08-25
severity: medium
cvss: 6.4
affected: "< v1.0.7"
fixed: v1.0.7
class: broken access control in DCR admin
relevance: medium
summary: "Team-scoped admin tokens could list and manage every OAuth client registered through dynamic client registration."
---

# GHSA-gj7g-7r6g-jc8v: Scoped admin OAuth DCR endpoints ignore token_teams restrictions and expose global registered clients

## What happened
The admin endpoints for dynamically registered OAuth clients ignored the token_teams restriction that other endpoints honor, so a token scoped to one team could see global registered clients and their metadata. The project also published a second advisory with the same title (GHSA-w8vq-gj3v-h664).

## Relevance to nauth
nauth stores DCR clients and exposes them through admin routes (src/admin/api.rs lists redirect_uris and metadata). nauth has a single admin role, so the scoping issue does not arise, but confirm that client listings never return secrets and are admin-only.

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-gj7g-7r6g-jc8v
