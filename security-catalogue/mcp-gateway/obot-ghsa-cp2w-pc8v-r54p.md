---
id: GHSA-cp2w-pc8v-r54p
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-11-20
severity: critical
cvss: 9.6
affected: ">= 0.21.1, <= 0.28.1"
fixed: "0.28.2"
class: authorization bypass (magic username)
relevance: medium
summary: "Users who renamed themselves to 'anonymous' skipped authorization on MCP server connections."
---

# GHSA-cp2w-pc8v-r54p: Users who rename themselves to "anonymous" can connect to MCP servers they were not granted

## What happened
The MCP connection access check skipped authorization for callers named anonymous, and users could change their own username, so any user could rename themselves and connect to servers they were not granted.

## Relevance to nauth
nauth identifies users by id (sub), not a mutable name. Check no code path treats a special email, name or client id as privileged, and that admin status is not derived from user-editable fields.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-cp2w-pc8v-r54p
