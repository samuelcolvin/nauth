---
id: GHSA-6whf-f7gm-x9cg
project: Official MCP Registry
category: mcp-gateway
published: 2026-11-27
severity: medium
cvss: unknown
affected: ">= 0.0.1, < 1.8.1"
fixed: "1.8.1"
class: authorization via delegated content
relevance: low
summary: "Control of an organization's GitHub Pages content could grant registry publishing rights for its namespace."
---

# GHSA-6whf-f7gm-x9cg: GitHub Pages site control could grant publishing rights for an organization’s registry namespace

## What happened
Namespace verification accepted proof hosted on the organization's Pages site, which may be editable by people who are not organization owners.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-6whf-f7gm-x9cg
