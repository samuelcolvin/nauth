---
id: teleport-18-10-1-x509-subject-forgery
project: teleport
category: identity
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.1"
class: auth bypass
relevance: low
summary: "Several Teleport trusted-cluster TLS paths skipped intended peer certificate verification, so a compromised leaf cluster could mint certs with any user and roles."
---

# teleport-18-10-1-x509-subject-forgery: Cross-cluster authentication bypass via x509 subject forgery

## What happened
In trusted-cluster setups, some TLS verification paths did not enforce the intended check of which cluster CA had issued the peer certificate. A compromised leaf cluster could therefore issue certificates naming arbitrary users and roles and have them accepted on certain cross-cluster paths, notably Kubernetes, Desktop and Application Access. Fixed in private release 18.10.1, announced in 18.10.7.

## Relevance to nauth
nauth has no x509 client certificates or federation between clusters. The closest analogue is the upstream's verification of the RS256 identity JWT from src/gateway/identity.rs: the upstream must pin nauth's JWKS and issuer rather than trust any well-formed token, which is documented but enforced by the upstream, not nauth.

## References
- https://goteleport.com/docs/changelog/
