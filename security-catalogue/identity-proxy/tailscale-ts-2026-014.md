---
id: TS-2026-014
project: Tailscale
category: identity-proxy
published: 2026-10-26
severity: unknown
cvss: unknown
affected: "< 1.104.4 (Tailscale SSH with forwarding allowed)"
fixed: "1.104.4"
class: privilege escalation
relevance: low
summary: "SSH Unix socket forwarding ran as root, letting users reach root-only sockets"
---

# TS-2026-014: Tailscale SSH Unix socket forwarding grants access to root-only sockets

## What happened
Tailscale SSH checked Unix socket forwarding paths as strings but performed the dial or bind as root. Peers allowed to forward could reach root-only sockets such as Docker or the tailscaled local API, replace sockets via remote forwarding, or race the path allowlist. Forwarding now runs as the authenticated user.

## Relevance to nauth
nauth has no SSH or socket forwarding. Not applicable.

## References
- https://tailscale.com/security-bulletins#ts-2026-014
