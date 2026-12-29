---
id: TS-2026-016
project: Tailscale
category: identity-proxy
published: 2026-10-26
severity: unknown
cvss: unknown
affected: "< 1.104.4 (Serve with Unix socket backends)"
fixed: "1.104.4"
class: privilege escalation
relevance: low
summary: "Serve TCP forwards to Unix sockets dialed as root and symlink checks ran only at reload"
---

# TS-2026-016: Serve Unix backends can reach the tailscaled local API and root-only sockets

## What happened
Serve could forward raw TCP to a Unix socket with no restriction, dialing as root, so bytes could reach the tailscaled local API. The symlink check for HTTP backends ran only when configuration reloaded, so a path could later be swapped for a symlink. Combined, a local operator could take over the node. The fix limits TCP forwards and rechecks targets on every dial.

## Relevance to nauth
nauth has no Unix socket backends; the upstream target is a loopback TCP port chosen by src/upstream.rs or a fixed host from config. Not applicable.

## References
- https://tailscale.com/security-bulletins#ts-2026-016
