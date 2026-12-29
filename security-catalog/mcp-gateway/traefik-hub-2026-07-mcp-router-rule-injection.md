---
id: traefik-hub-2026-07-mcp-router-rule-injection
project: Traefik Hub (MCP plugin)
category: mcp-gateway
published: 2026-07-01
severity: unknown
cvss: unknown
affected: Traefik Hub gateway before v3.20.6 and v3.19.11
fixed: v3.20.6, v3.19.11
class: router rule injection
relevance: low
summary: "Traefik Hub release notes for 2026-07-01 list a fix for router rule injection in the MCP plugin."
---

# traefik-hub-2026-07-mcp-router-rule-injection: Router rule injection in the Traefik Hub MCP plugin

## What happened
Traefik Hub gateway v3.20.6 and v3.19.11 (2026-07-01) fixed "router rule injection in the MCP plugin". The same release fixed the OPA middleware forwarding headers by deleting existing forward headers before adding new ones. No CVE or advisory with details was found, so impact and affected range are unknown.

## Relevance to nauth
The OPA header fix is the same pattern nauth follows in to_upstream (src/headers.rs): remove client-supplied identity and forwarding headers, then add its own. nauth has no router rules built from request data.

## References
- https://doc.traefik.io/traefik-hub/api-management/release-notes
