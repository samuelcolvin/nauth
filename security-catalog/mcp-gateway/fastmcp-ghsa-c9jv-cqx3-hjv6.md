---
id: GHSA-c9jv-cqx3-hjv6
project: FastMCP
category: mcp-gateway
published: 2026-12-12
severity: high
cvss: unknown
affected: ">= 4.0.0, < 4.2.9"
fixed: "4.2.9"
class: auth bypass (middleware skipped)
relevance: low
summary: "Task-mode tool calls on a mounted server skipped that server's middleware, including AuthMiddleware."
---

# GHSA-c9jv-cqx3-hjv6: Tasks on a mounted server skipped that server's middleware, including AuthMiddleware

## What happened
With the tasks extension, a tools/call that asked to run as a task was submitted by the parent server before reaching the mounted child, so the child's authentication middleware never ran.

## Relevance to nauth
nauth has no mounted sub-servers. The general point: every route, including long-running or deferred ones, must pass through auth.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-c9jv-cqx3-hjv6
