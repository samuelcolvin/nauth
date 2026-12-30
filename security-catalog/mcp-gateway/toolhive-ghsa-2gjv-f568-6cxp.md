---
id: GHSA-2gjv-f568-6cxp
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-09-26
severity: high
cvss: 8.1
affected: ">= 0.8.1, < 0.51.3"
fixed: "0.51.3"
class: login CSRF / session fixation
relevance: high
summary: "The OAuth callback accepted an upstream login completed by a browser that did not start the flow."
---

# GHSA-2gjv-f568-6cxp: OAuth callback accepts an upstream login from a browser that did not start the flow

## What happened
The state in the callback query was the only link to the pending flow, so an attacker could start a flow, have a victim complete the upstream login, and bind the victim's identity to the attacker's flow, or the reverse.

## Relevance to nauth
Directly relevant to nauth's Google and GitHub callbacks (src/gateway/login.rs): state must be checked against a cookie set in the starting browser. nauth keeps sign-in state in a cookie with the PKCE verifier; confirm the callback requires that cookie and compares state with it.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-2gjv-f568-6cxp
