---
id: GHSA-4q5v-c23h-2v6h
project: Envoy Gateway
category: proxy-webserver
published: 2026-09-03
severity: medium
cvss: 6.5
affected: "<1.8.4, < 1.9.1"
fixed: 1.8.4, 1.9.1
class: DoS (lock held across I/O)
relevance: low
summary: "The OCI permission cache held a lock during remote registry I/O, so a slow tenant-controlled registry blocked translation for all tenants"
---

# GHSA-4q5v-c23h-2v6h: Lock held across remote I/O in OCI permission cache enables cross-tenant control-plane DoS

## What happened
Envoy Gateway held a lock in its OCI permission cache while talking to a remote registry. A tenant controlling a registry referenced by an EnvoyExtensionPolicy could tarpit it and block config translation for every tenant until it responded.

## Relevance to nauth
The general pattern (holding a lock across network I/O) is worth checking in nauth: src/gateway/login.rs GoogleKeys::find releases the read lock before fetching and takes the write lock only to store the result, so it does not have this problem. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-4q5v-c23h-2v6h
