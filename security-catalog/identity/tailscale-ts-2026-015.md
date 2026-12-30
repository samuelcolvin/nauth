---
id: TS-2026-015
project: Tailscale
category: identity
published: 2026-10-26
severity: unknown
cvss: unknown
affected: "< 1.104.4 (Tailscale SSH server)"
fixed: "1.104.4"
class: DoS
relevance: low
summary: "Authenticated SSH peers could grow tailscaled memory with window-change and env messages until OOM"
---

# TS-2026-015: Memory exhaustion in Tailscale SSH session handling

## What happened
A peer with a permitted SSH session could keep sending window-change messages and environment additions, each growing state inside tailscaled. The memory was not freed when the peer left, so sustained abuse could get tailscaled killed for running out of memory. The fix bounds per-session memory and frees it on disconnect.

## Relevance to nauth
nauth holds little per-connection state; src/gateway/proxy.rs streams bodies and splices WebSockets rather than buffering them. The general point (bounded per-connection state freed on close) is worth keeping in mind for the recheck task on long connections in src/gateway/proxy.rs.

## References
- https://tailscale.com/security-bulletins#ts-2026-015
