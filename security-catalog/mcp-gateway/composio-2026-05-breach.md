---
id: composio-2026-05-breach
project: Composio
category: mcp-gateway
published: 2026-05-21
severity: unknown
cvss: unknown
affected: Composio hosted platform
fixed: incident response by Composio
class: platform breach / stored OAuth token theft
relevance: medium
summary: "Attackers reached Composio auxiliary systems via an employee Gmail OAuth token and magic-link sign-in, exposing customer API keys and GitHub OAuth tokens."
---

# composio-2026-05-breach: Composio May 2026 security incident

## What happened
Composio, a hosted tool and MCP integration platform, disclosed an incident on 2026-05-21. Its update says the attacker compromised employee Gmail OAuth tokens and used magic-link sign-in to reach auxiliary systems; an auxiliary cache likely accessed held 5,241 API keys, and about 5,001 GitHub connections were affected. Reports say customers had to rotate keys and reconnect integrations.

## Relevance to nauth
Two lessons: email magic-link sign-in makes mailbox access equal account access, and stored refresh tokens are a high-value target. nauth stores only hashes of its own tokens (src/gateway/oauth.rs) and holds no upstream OAuth tokens; keep it that way, and keep NAUTH_SECRET and the token store separate from caches.

## References
- https://composio.dev/blog/composio-may-2026-security-incident
- https://material.security/resources/the-composio-breach-one-token-10242-doors
