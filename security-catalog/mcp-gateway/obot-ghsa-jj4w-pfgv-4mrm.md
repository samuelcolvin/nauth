---
id: GHSA-jj4w-pfgv-4mrm
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-05-08
severity: critical
cvss: unknown
affected: All versions
fixed: The fix is to documentation only
class: insecure default (auth disabled)
relevance: medium
summary: "The documented Docker quickstart exposed Obot on 0.0.0.0:8080 with authentication off, giving owner access to anyone."
---

# GHSA-jj4w-pfgv-4mrm: Quickstart Docker deployment exposes unauthenticated Owner/Admin access

## What happened
Following the README's quickstart started Obot on all interfaces with authentication disabled by default, so anyone on the network had owner and admin access. The fix was to the documentation.

## Relevance to nauth
Check nauth's quickstart, examples/nauth.toml and Docker image defaults: none should run without authentication or listen publicly with example secrets.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-jj4w-pfgv-4mrm
