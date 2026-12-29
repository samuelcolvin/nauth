---
id: GHSA-gh7q-fc5g-jqj5
project: Envoy Gateway
category: proxy-webserver
published: 2026-09-03
severity: high
cvss: 7.7
affected: "< 1.8.4, < 1.9.1"
fixed: 1.8.4, 1.9.1
class: DoS (control-plane panic)
relevance: low
summary: "A SecurityPolicy targeting an unprogrammed TCP listener made the translation loop panic repeatedly, freezing config updates for all tenants"
---

# GHSA-gh7q-fc5g-jqj5: SecurityPolicy targeting unprogrammed TCP listener enables cross-tenant control-plane denial-of-service

## What happened
A tenant who could create a SecurityPolicy targeting a Gateway TCP listener that was not programmed caused repeated panics in the controller's translation loop. The controller recovered each time, but the aborted cycles blocked config updates for every tenant for as long as the listener stayed unready. The data plane kept serving the last config.

## Relevance to nauth
Kubernetes control-plane issue; nauth has no analogue. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-gh7q-fc5g-jqj5
