---
id: mcp-remote F-09 (no CVE)
project: mcp-remote
category: mcp-oauth-jwt
published: unknown
severity: unknown
cvss: unknown
affected: mcp-remote 0.0.11 through 0.1.38
fixed: unknown (0.1.37 added 0600 file permissions, not encryption)
class: cleartext token storage
relevance: low
summary: "mcp-remote stores OAuth access/refresh tokens, client secrets and PKCE verifiers in cleartext under ~/.mcp-auth"
---

# mcp-remote F-09 (no CVE): mcp-remote stores OAuth access/refresh tokens, client secrets and PKCE verifiers in cleartext under ~/.mcp-auth

## What happened
The playb0t research reports that mcp-remote writes access tokens, refresh tokens, client secrets and PKCE verifiers as plain files in ~/.mcp-auth/. Restrictive permissions arrived in 0.1.37, but anything running as the same user, backup and sync tools, or forensic copies can read them. A CVE was listed as pending.

## Relevance to nauth
Server-side analogue: nauth stores only keyed hashes of its codes and tokens (src/gateway/oauth.rs load uses verify_secret) and seals keys at rest (src/crypto.rs, src/gateway/identity.rs), so a store dump does not yield usable tokens. Keep it that way for any new credential type.

## References
- https://github.com/playb0t/mcp-remote-oauth-security/blob/v1.0.1/advisories/F-09-cleartext-token-storage.md
- https://github.com/playb0t/mcp-remote-oauth-security
