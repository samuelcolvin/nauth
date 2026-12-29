---
id: GHSA-2qcm-3gv6-2mfc
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-10-06
severity: high
cvss: 8.1
affected: "< 0.26.0"
fixed: "0.26.0"
class: login CSRF / credential phishing
relevance: high
summary: "An attacker could start a CLI login, send the link to a signed-in user, and collect the API key created when they opened it."
---

# GHSA-2qcm-3gv6-2mfc: CLI login flow could be used to steal another user's API key

## What happened
The CLI login flow created an API key for whoever opened the link and returned it to the session that started the flow, without the victim confirming or the flow being bound to them.

## Relevance to nauth
Relevant if nauth offers any link-based token issuance (OAuth consent, temporary links). nauth requires an explicit Allow click on the consent page with a same-origin POST and shows the client name and redirect host. Check that every flow issuing a credential to another party has a consent step.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-2qcm-3gv6-2mfc
