---
id: GHSA-jpxv-989p-f3pf
project: mcp-atlassian (remote MCP server)
category: mcp-gateway
published: 2026-11-08
severity: medium
cvss: 5.9
affected: "< 0.24.1"
fixed: "0.24.1"
class: SSRF / credential exfiltration
relevance: low
summary: "In external-auth mode the request URL header could send forwarded credentials to an allowed but attacker-chosen host."
---

# GHSA-jpxv-989p-f3pf: SSRF + credential exfiltration via the request URL header in external-auth mode

## What happened
The SSRF guard trusted configured domains, but in external-auth mode a caller-supplied URL header chose which host received the caller's forwarded credentials.

## Relevance to nauth
nauth never lets a request header choose a destination for credentials. Not applicable.

## References
- https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-jpxv-989p-f3pf
