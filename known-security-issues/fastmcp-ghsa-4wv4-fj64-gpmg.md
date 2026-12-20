---
id: GHSA-4wv4-fj64-gpmg
project: FastMCP
category: mcp-gateway
published: 2026-12-12
severity: medium
cvss: unknown
affected: fastmcp >= 4.0.0, < 4.2.9; fastmcp-slim >= 4.0.0, < 4.2.9
fixed: fastmcp 4.2.9; fastmcp-slim 4.2.9
class: identity confusion across IdPs
relevance: medium
summary: "OAuthProxy merged ID-JAG users from different identity providers that shared a subject value."
---

# GHSA-4wv4-fj64-gpmg: OAuthProxy merged ID-JAG users from different identity providers who share a subject

## What happened
The proxy minted its own tokens with itself as issuer for every trusted IdP, so two users from different providers with the same sub became the same principal.

## Relevance to nauth
Relevant: nauth accepts Google and GitHub logins. Users are keyed by nauth's own id and looked up by email, not by provider sub; check that a GitHub numeric id and a Google sub can never map to the same user except through a verified email match, and that email matching across providers is intended (see LiteLLM CVE-2026-93355).

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-4wv4-fj64-gpmg
