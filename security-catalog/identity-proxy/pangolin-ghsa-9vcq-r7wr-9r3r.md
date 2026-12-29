---
id: GHSA-9vcq-r7wr-9r3r
project: Pangolin
category: identity-proxy
published: 2026-11-19
severity: medium
cvss: 5.4
affected: "< 1.27.0"
fixed: "1.27.0"
class: missing authorization
relevance: low
summary: "Olm peer/add installs WireGuard peers on sites the client is not associated with, skipping the handshake ACL"
---

# GHSA-9vcq-r7wr-9r3r: olm peer/add skips the site association ACL that handshake enforces

## What happened

Pangolin's newer handshake path enforced client-to-site associations, but an older peer/add WebSocket handler did not. A client could ask to be peered with sites it had no grant for.

## Relevance to nauth

nauth has no WireGuard or device tunnelling. Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-9vcq-r7wr-9r3r
