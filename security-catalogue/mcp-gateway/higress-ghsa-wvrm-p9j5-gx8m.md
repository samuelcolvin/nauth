---
id: GHSA-wvrm-p9j5-gx8m
project: Higress
category: mcp-gateway
published: 2026-11-06
severity: high
cvss: unknown
affected: ">= 2.1.8, <= 2.2.4"
fixed: "2.2.5"
class: missing authorization
relevance: low
summary: "An enabled RAG MCP server let untrusted clients write to Milvus and plant stored prompt injections."
---

# GHSA-wvrm-p9j5-gx8m: Unauthorized Milvus writes and stored prompt injection when an explicitly enabled RAG MCP server is exposed to untrusted clients

## What happened
Deployments that enabled the RAG MCP server and exposed it to clients not allowed to manage the knowledge base let those clients write documents, which could carry prompt injection for later users.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-wvrm-p9j5-gx8m
