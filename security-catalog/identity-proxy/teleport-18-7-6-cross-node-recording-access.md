---
id: teleport-18-7-6-cross-node-recording-access
project: teleport
category: identity-proxy
published: 2026-04-29
severity: high
cvss: unknown
affected: unknown
fixed: "18.7.4"
class: IDOR
relevance: low
summary: "Teleport did not fully authorize system service access to recordings and audit logs, so a compromised SSH node could read other nodes data."
---

# teleport-18-7-6-cross-node-recording-access: Cross-node session recording access

## What happened
When a Teleport system service such as an SSH node asked for session recordings or audit events, the Auth service did not limit it to its own data. A compromised node could read audit events and recordings from every other node in the cluster. Announced in 18.7.6.

## Relevance to nauth
Not applicable: nauth has no per-node service identities or audit stream. Session and token records in src/store.rs are only reachable through admin endpoints.

## References
- https://goteleport.com/docs/changelog/
