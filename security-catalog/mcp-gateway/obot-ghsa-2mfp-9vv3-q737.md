---
id: GHSA-2mfp-9vv3-q737
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-10-31
severity: medium
cvss: 6.4
affected: ">= v0.9.0, <= v0.26.3"
fixed: v0.27.0
class: command injection
relevance: low
summary: "File-type config values were written into a shell heredoc, so a line containing EOF could inject commands."
---

# GHSA-2mfp-9vv3-q737: Command injection in Docker MCP server file setup

## What happened
On the Docker backend, configuration values were embedded into a shell script run in an init container; a value with a line reading EOF ended the heredoc and ran attacker commands.

## Relevance to nauth
nauth does not generate shell scripts. Not applicable.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-2mfp-9vv3-q737
