---
id: TS-2026-007
project: Tailscale
category: identity
published: 2026-07-10
severity: unknown
cvss: unknown
affected: "< 1.98.9 (nodes hosting Tailscale Services)"
fixed: "1.98.9"
class: access control bypass
relevance: low
summary: "Service IPs accepted traffic on unadvertised ports and forwarded it to loopback-only listeners"
---

# TS-2026-007: Tailscale Services expose loopback-bound listeners via unadvertised ports

## What happened
A node advertising a Tailscale Service accepted packets to the service IP on any port, not just the advertised ones, and handed them to whatever listened on loopback at that port. Users granted access to the service could thereby reach local-only processes. The fix drops such packets with a TCP RST.

## Relevance to nauth
nauth is not a network-layer forwarder. The nearby concern is that the upstream started by src/upstream.rs listens on 127.0.0.1 and trusts the nauth JWT; anything else able to reach that loopback port bypasses nauth, which is why src/gateway/identity.rs requires the upstream to verify the JWT rather than trust the connection.

## References
- https://tailscale.com/security-bulletins#ts-2026-007
