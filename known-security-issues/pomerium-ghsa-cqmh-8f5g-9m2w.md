---
id: GHSA-cqmh-8f5g-9m2w
project: Pomerium
category: mcp-gateway
published: 2026-10-27
severity: medium
cvss: 6.3
affected: pomerium/pomerium <= 0.33.4; pomerium/ingress-controller <= 0.33.4
fixed: pomerium/pomerium 0.33.5; pomerium/ingress-controller 0.33.5
class: authorization bypass (parser differential)
relevance: low
summary: "mcp_tool rules could be bypassed by tools/call requests that the authorizer read differently from the upstream server."
---

# GHSA-cqmh-8f5g-9m2w: MCP `mcp_tool` rules can be bypassed by tool calls that authorize misreads

## What happened
On MCP routes, the authorize service could evaluate a tools/call without seeing the tool the upstream would actually run, so any user allowed on the route could call tools the mcp_tool rules should have blocked.

## Relevance to nauth
nauth does not implement per-tool rules. Low relevance.

## References
- https://github.com/pomerium/pomerium/security/advisories/GHSA-cqmh-8f5g-9m2w
