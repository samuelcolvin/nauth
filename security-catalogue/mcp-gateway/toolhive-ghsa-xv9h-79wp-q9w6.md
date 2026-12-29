---
id: GHSA-xv9h-79wp-q9w6
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-08-28
severity: high
cvss: 8.3
affected: ">= 0.43.0, < 0.45.0"
fixed: "0.45.0"
class: CSRF on local management API
relevance: low
summary: "Cross-origin pages could create workloads with chosen host bind mounts through thv serve."
---

# GHSA-xv9h-79wp-q9w6: Cross-origin browser page can create workloads with attacker-chosen host bind mounts via `thv serve` TCP API

## What happened
The management API accepted state-changing requests from other origins with no authentication.

## Relevance to nauth
nauth's admin API requires an admin credential. Check admin routes reached with a session cookie also enforce same_origin().

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-xv9h-79wp-q9w6
