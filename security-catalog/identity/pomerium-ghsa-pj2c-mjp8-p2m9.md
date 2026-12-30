---
id: GHSA-pj2c-mjp8-p2m9
project: Pomerium
category: identity
published: 2026-10-02
severity: low
cvss: 3.7
affected: v0.32.0 - v0.33.3
fixed: v0.33.4
class: DoS
relevance: low
summary: "Filter misconfiguration prevented upstream connection reuse across clients, causing excessive upstream connections"
---

# GHSA-pj2c-mjp8-p2m9: Upstream connections not being reused can cause denial of service

## What happened

An HTTP filter configuration in Pomerium stopped connections to an upstream being shared across different downstream clients. With many distinct client IPs, such as internet bot traffic, upstream connection counts could grow until performance degraded.

## Relevance to nauth

nauth's src/gateway/proxy.rs forwards to a single upstream; it is worth checking that its HTTP client pools and reuses upstream connections and does not open one per downstream connection, but the specific Envoy bug does not apply.

## References

- https://github.com/pomerium/pomerium/security/advisories/GHSA-pj2c-mjp8-p2m9
