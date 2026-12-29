---
id: GHSA-gffq-g4jm-4rph
project: Official MCP Registry
category: mcp-gateway
published: 2026-12-06
severity: high
cvss: 7.1
affected: ">= 0.0.1, < 1.8.22"
fixed: "1.8.22"
class: authentication weakness
relevance: low
summary: "Incomplete credential validation could let a third party publish under a name they did not control."
---

# GHSA-gffq-g4jm-4rph: Authentication weakness could allow unauthorized publishing

## What happened
The registry did not fully validate the credentials used to prove namespace ownership, so under certain conditions someone could publish servers under another party's namespace.

## Relevance to nauth
nauth is not a registry. Low relevance.

## References
- https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-gffq-g4jm-4rph
