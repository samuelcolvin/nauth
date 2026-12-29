---
id: GHSA-3v23-pcx8-rq4c
project: 1MCP agent
category: mcp-gateway
published: 2026-11-18
severity: high
cvss: 7.5
affected: ">= 0.9.0, <= 0.32.2"
fixed: 0.33.0-beta1
class: DNS rebinding
relevance: low
summary: "The local HTTP MCP service accepted unexpected Host headers."
---

# GHSA-3v23-pcx8-rq4c: Unexpected Host headers accepted by the local HTTP MCP service

## What happened
Without Host validation, a website using DNS rebinding to loopback could reach an unauthenticated local runtime and its capabilities.

## Relevance to nauth
nauth validates Host. No action needed.

## References
- https://github.com/1mcp-app/agent/security/advisories/GHSA-3v23-pcx8-rq4c
