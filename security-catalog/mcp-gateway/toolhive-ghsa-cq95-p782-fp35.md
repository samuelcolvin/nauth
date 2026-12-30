---
id: GHSA-cq95-p782-fp35
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-11
severity: medium
cvss: 5.9
affected: "<= 0.78.1"
fixed: "0.79.0"
class: IdP mix-up
relevance: medium
summary: "With several upstream identity providers sharing one callback, a later provider could impersonate users of another."
---

# GHSA-cq95-p782-fp35: Multi-upstream IdP mix-up lets a later upstream impersonate users

## What happened
Every upstream IdP redirected back to the same /oauth/callback, and the server did not bind the callback to the provider the flow started with, so a malicious or compromised provider could complete a flow meant for another.

## Relevance to nauth
Relevant: nauth supports Google and GitHub, but each has its own callback path (/auth/login/{method}/callback in src/gateway/login.rs) and the state cookie records the method. Check the callback rejects a state created for the other provider.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-cq95-p782-fp35
