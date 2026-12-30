---
id: TS-2026-011
project: Tailscale
category: identity
published: 2026-08-18
severity: unknown
cvss: unknown
affected: "< 1.102.3 (4via6 subnet routers)"
fixed: "1.102.3"
class: SSRF
relevance: low
summary: "4via6 subnet routers forwarded to loopback, link-local and metadata addresses embedded in IPv6"
---

# TS-2026-011: 4via6 subnet router forwards to host-scoped IPv4 addresses

## What happened
Subnet routers using 4via6 extracted the embedded IPv4 address and forwarded traffic without checking what kind of address it was. A peer with ACL access could reach loopback services on the router and, in the cloud, the instance metadata endpoint with its credentials. The fix refuses loopback, link-local, multicast and broadcast destinations.

## Relevance to nauth
nauth forwards only to the configured upstream and never to a client-chosen address, so there is no SSRF surface of this kind. Outbound fetches in src/gateway/login.rs go only to fixed Google/GitHub endpoints.

## References
- https://tailscale.com/security-bulletins#ts-2026-011
