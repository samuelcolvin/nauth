---
id: GHSA-6gqg-32mr-c5mr
project: 1MCP agent
category: mcp-gateway
published: 2026-11-18
severity: medium
cvss: 5.4
affected: >= 0.13.0, <= 0.32.0-beta1
fixed: 0.32.0
class: stored XSS on consent page
relevance: high
summary: "A malicious OAuth client display name executed script on the consent page."
---

# GHSA-6gqg-32mr-c5mr: Stored cross-site scripting in the OAuth consent page

## What happened
The consent page rendered the dynamically registered client name without escaping, so registering a client with HTML in its name ran script in the authorization server's origin when a user viewed the consent screen.

## Relevance to nauth
Directly relevant: nauth renders client_name (and client_uri, logo_uri) from DCR on consent.html. src/oauth.rs strips control characters and caps length, but HTML escaping depends on the template code in src/pages.rs. Verify escaping and that the CSP forbids script.

## References
- https://github.com/1mcp-app/agent/security/advisories/GHSA-6gqg-32mr-c5mr
