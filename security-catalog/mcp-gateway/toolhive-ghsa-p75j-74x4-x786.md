---
id: GHSA-p75j-74x4-x786
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-03
severity: medium
cvss: 4.2
affected: ">= 0.8.0, < 0.74.0"
fixed: "0.74.0"
class: refresh token reuse not detected
relevance: high
summary: "The embedded authorization server rotated refresh tokens but never detected reuse of a retired one."
---

# GHSA-p75j-74x4-x786: Embedded authorization server never detects refresh token reuse

## What happened
Presenting a retired refresh token was simply refused; the server did not treat it as theft and revoke the token family, as OAuth 2.1 recommends for public clients.

## Relevance to nauth
nauth implements reuse detection: use_once and revoke_family in src/gateway/oauth.rs revoke the chain when a used refresh token or code is presented again. Keep a test for it.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-p75j-74x4-x786
