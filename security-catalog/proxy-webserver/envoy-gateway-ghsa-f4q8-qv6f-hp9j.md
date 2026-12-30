---
id: GHSA-f4q8-qv6f-hp9j
project: Envoy Gateway
category: proxy-webserver
published: 2026-12-16
severity: medium
cvss: 6.1
affected: ">= 1.4.0, < 1.9.5; >= 1.10.0, < 1.10.1"
fixed: 1.9.5, 1.10.1
class: authorization bypass (unbound client field)
relevance: low
summary: "The xDS server picked a snapshot by client-supplied node.Cluster without binding it to the authenticated identity, leaking another tenant's TLS keys and OIDC secrets"
---

# GHSA-f4q8-qv6f-hp9j: xDS snapshot selected by client-supplied node.Cluster with no binding to authenticated identity

## What happened
In GatewayNamespaceMode, TokenReview checked only that node.Id matched the token's pod name, while the snapshot cache selected a configuration by node.Cluster, which the client supplies freely. A tenant could set node.Cluster to a victim gateway's key and receive its full snapshot, including TLS private keys and OIDC client secrets.

## Relevance to nauth
Control-plane issue. The general lesson, authorize on the field you actually use to select data, matches nauth's per-user record lookups in src/store.rs and src/gateway/oauth.rs, which key on the authenticated identity. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-f4q8-qv6f-hp9j
