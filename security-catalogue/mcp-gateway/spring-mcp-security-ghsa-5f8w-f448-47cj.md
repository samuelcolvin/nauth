---
id: GHSA-5f8w-f448-47cj
project: Spring AI mcp-security
category: mcp-gateway
published: 2026-08-06
severity: medium
cvss: 5.8
affected: "<= 0.1.13"
fixed: "0.1.14"
class: SSRF (CIMD / OIDC discovery)
relevance: low
summary: "CIMD auto-registration did OIDC discovery against unvalidated issuer URLs."
---

# GHSA-5f8w-f448-47cj: MCP client CIMD auto-registration performs OIDC discovery SSRF using unvalidated authorization server issuer URLs

## What happened
The client library fetched discovery documents from issuer URLs supplied by servers without the SSRF mitigations the MCP spec requires, so a malicious server could make the client host reach internal addresses.

## Relevance to nauth
Relevant only if nauth adds CIMD or acts as an OAuth client to MCP servers. Not applicable today.

## References
- https://github.com/spring-ai-community/mcp-security/security/advisories/GHSA-5f8w-f448-47cj
