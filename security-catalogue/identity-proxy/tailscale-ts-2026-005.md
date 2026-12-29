---
id: TS-2026-005
project: Tailscale
category: identity-proxy
published: 2026-06-03
severity: unknown
cvss: unknown
affected: "< 1.98.9 (Linux/Unix, Serve with a non-root operator)"
fixed: "1.98.9"
class: privilege escalation
relevance: low
summary: "Non-root Serve operator could make root tailscaled proxy to privileged Unix sockets such as Docker"
---

# TS-2026-005: Non-root operator can proxy Serve traffic to privileged Unix sockets

## What happened
Tailscale Serve limited filesystem handlers to root but forgot Unix socket proxy targets. A non-root operator could configure Serve to forward to a socket they could not open themselves, and tailscaled, running as root, would connect on their behalf. Docker, containerd and CRI sockets were the obvious targets. The fix requires root for socket targets as well.

## Relevance to nauth
nauth has no Unix socket backends and no notion of a local operator configuring targets; the upstream address is fixed by config and src/upstream.rs only dials 127.0.0.1 ports it chose. Not applicable.

## References
- https://tailscale.com/security-bulletins#ts-2026-005
