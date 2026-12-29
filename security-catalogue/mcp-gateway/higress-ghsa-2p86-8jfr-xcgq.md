---
id: GHSA-2p86-8jfr-xcgq
project: Higress
category: mcp-gateway
published: 2026-11-30
severity: high
cvss: 7.6
affected: "<= 2.2.5"
fixed: "2.2.6"
class: configuration injection
relevance: low
summary: "An Ingress annotation value was interpolated into gateway-wide EnvoyFilter JSON without escaping (mcp-session configuration)."
---

# GHSA-2p86-8jfr-xcgq:  Ingress annotation value is interpolated into the gateway-wide EnvoyFilter JSON without escaping (mcp-session configuration injection)

## What happened
A namespace-scoped Ingress editor could put JSON into an MCP session annotation and alter the shared gateway configuration that applies to other routes.

## Relevance to nauth
nauth has a single trusted configuration file. Not applicable.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-2p86-8jfr-xcgq
