---
id: GHSA-cv8w-jqg2-jg55
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-10-31
severity: medium
cvss: 4.7
affected: "<= v0.26.3"
fixed: v0.27.0
class: open redirect
relevance: medium
summary: "The sign-in rd redirect check could be bypassed with a tab character, as in /<tab>/evil.example.com."
---

# GHSA-cv8w-jqg2-jg55: Open redirect via tab character in sign-in redirect

## What happened
The redirect validation saw a path on Obot's own site, but browsers strip tabs and newlines from URLs, turning the value into //evil.example.com and sending users off site after sign-in.

## Relevance to nauth
Relevant: nauth redirects to a stored return-to path after Google or GitHub login (src/gateway/login.rs around line 147). Check the validation rejects control characters, backslashes and anything that a browser would normalize to //host.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-cv8w-jqg2-jg55
