---
id: GHSA-39hv-x76v-j25m
project: FastMCP
category: mcp-gateway
published: 2026-12-09
severity: low
cvss: unknown
affected: fastmcp >= 2.13.0, < 4.2.1; fastmcp-slim >= 3.3.0b1, < 4.2.1
fixed: fastmcp 4.2.1; fastmcp-slim 4.2.1
class: consent bypass
relevance: medium
summary: "OAuthProxy remembered consent by client id and redirect URI only, not by scopes."
---

# GHSA-39hv-x76v-j25m: OAuthProxy remembered consent was not bound to the requested scopes

## What happened
Once a user consented, later requests from the same client and redirect URI were approved automatically even if they asked for more scopes.

## Relevance to nauth
nauth does not remember consent; each authorization shows the consent page. If remembered consent is ever added, bind it to client, redirect URI, resource and scopes.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-39hv-x76v-j25m
