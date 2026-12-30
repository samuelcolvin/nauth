---
id: GHSA-jwgp-hqmv-m4p6
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-11-20
severity: high
cvss: 7.1
affected: "<= 0.28.1"
fixed: "0.28.2"
class: CSRF from same-site origins
relevance: high
summary: "State-changing API requests authenticated by cookie were accepted from other origins on the same site."
---

# GHSA-jwgp-hqmv-m4p6: Cross-site request forgery from same-site origins lets an attacker act as a signed-in Obot user

## What happened
Obot relied on SameSite cookies and did not check the request origin, so script on a sibling subdomain (same site, different origin) could make signed-in users perform actions.

## Relevance to nauth
Relevant: nauth's same_origin() in src/gateway/login.rs requires Sec-Fetch-Site == same-origin (rejecting same-site) or an exact Origin match, and is used for the consent POST and logout. Check every cookie-authenticated state-changing route, including admin routes reached with a session, uses it.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-jwgp-hqmv-m4p6
