---
id: GHSA-f3jp-x8mp-pf7g
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-04
severity: low
cvss: 3.1
affected: ">= 0.11.3, < 0.75.0"
fixed: "0.75.0"
class: cross-session state confusion
relevance: low
summary: "Tool annotations learned from one session's tools/list were applied to calls in another."
---

# GHSA-f3jp-x8mp-pf7g: Tool annotations learned in one MCP session are applied to calls in another

## What happened
The authorization middleware cached tool hints like readOnlyHint globally, so one session's backend responses influenced policy decisions in other sessions.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-f3jp-x8mp-pf7g
