---
id: GHSA-6fwv-3h4c-37j9
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-09-17
severity: high
cvss: 8.1
affected: ">= 0.21.1, <= 0.24.1"
fixed: unknown
class: incomplete fix / authorization bypass
relevance: low
summary: "The fix for the /mcp-connect authorization bypass missed /mcp-connect-composite/."
---

# GHSA-6fwv-3h4c-37j9: UI-fallback deny list covers /mcp-connect/ but not /mcp-connect-composite/, reopening the GHSA-vw82 authorization bypass

## What happened
The deny list added for GHSA-vw82-7fv8-r6gp matched the /mcp-connect/ prefix only, so the composite route fell through to the permissive UI fallback and the bypass returned.

## Relevance to nauth
Lesson for prefix-based allow and deny lists in nauth (public paths, and its own reserved paths in src/config.rs `Paths::is_reserved`): match on segment boundaries and test sibling paths.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-6fwv-3h4c-37j9
