---
id: TS-2026-002
project: Tailscale
category: identity-proxy
published: 2026-05-13
severity: unknown
cvss: unknown
affected: 1.56.0 - 1.98.0 (web interface enabled)
fixed: "1.98.0"
class: auth bypass
relevance: low
summary: "Tailscale client web interface /api/routes reset exit node and subnet routes on an empty body without checking the caller held those grants"
---

# TS-2026-002: ACL capability bypass in the client's local web interface

## What happened

The Tailscale client's local web interface gates changes to exit node and advertised subnet routes by ACL grants. A handler bug reset both settings when the request body was empty, before checking whether the caller held the grants. A tailnet node with access to port 5252 could disable exit nodes and clear subnet routes on other nodes.

## Relevance to nauth

The pattern, acting on a default before checking authorization, is worth keeping in mind for src/admin.rs handlers (authorize first, then parse and act), which the `authenticate` middleware enforces before a body is read. nauth has no routing or VPN features, so the specific bug does not apply.

## References

- https://tailscale.com/security-bulletins#ts-2026-002
