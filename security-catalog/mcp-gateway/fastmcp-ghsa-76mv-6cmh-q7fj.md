---
id: GHSA-76mv-6cmh-q7fj
project: FastMCP
category: mcp-gateway
published: 2026-10-16
severity: medium
cvss: unknown
affected: ">= 4.0.0b1, < 4.1.0"
fixed: "4.1.0"
class: identity confusion across auth sources
relevance: low
summary: "MultiAuth discarded which provider authenticated a token and merged security state across providers."
---

# GHSA-76mv-6cmh-q7fj: MultiAuth source confusion merges security state across independent authentication providers

## What happened
Tokens from independent providers were treated alike after validation, so state keyed on claims could be shared between users of different providers.

## Relevance to nauth
See GHSA-4wv4-fj64-gpmg; check nauth keeps credential kinds separate (session, token, oauth, link) when deriving identity (src/gateway/auth.rs nauth_via).

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-76mv-6cmh-q7fj
