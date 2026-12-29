---
id: GHSA-27cv-w74p-v9g3
project: 1MCP agent
category: mcp-gateway
published: 2026-11-18
severity: critical
cvss: 9.1
affected: ">= 0.29.0-beta1, <= 0.35.0-beta.3"
fixed: 0.35.0-beta.4
class: unsigned client context injection
relevance: low
summary: "Unsigned client-supplied context could influence backend server launch templates."
---

# GHSA-27cv-w74p-v9g3: Unsigned client context could influence backend server templates

## What happened
Operator-defined templates used values from client context without signature, so clients could change launch settings, for example exposing directories outside the intended project path.

## Relevance to nauth
nauth signs the context it passes upstream (the JWT). Not applicable otherwise.

## References
- https://github.com/1mcp-app/agent/security/advisories/GHSA-27cv-w74p-v9g3
