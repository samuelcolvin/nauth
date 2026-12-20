---
id: GHSA-pq3m-fxpf-hx83
project: kgateway
category: mcp-gateway
published: 2026-12-17
severity: medium
cvss: 5.4
affected: github.com/kgateway-dev/kgateway/v2 >= 2.5.0, <= 2.5.2; github.com/kgateway-dev/kgateway/v2 >= 2.4.0, <= 2.4.8
fixed: github.com/kgateway-dev/kgateway/v2 2.5.3; github.com/kgateway-dev/kgateway/v2 2.4.9
class: auth bypass via policy merge
relevance: low
summary: "A delegated child route could switch off the parent route's authentication even when the parent was meant to win conflicts."
---

# GHSA-pq3m-fxpf-hx83: Delegated child TrafficPolicy can disable the parent's authentication under DeepMergePreferParent

## What happened
Under the DeepMergePreferParent setting, documented as parent wins, the owner of a delegated child HTTPRoute could still remove or replace authentication configured on the parent.

## Relevance to nauth
nauth has no delegated configuration. Not applicable.

## References
- https://github.com/kgateway-dev/kgateway/security/advisories/GHSA-pq3m-fxpf-hx83
