---
id: TS-2026-019
project: Tailscale
category: identity
published: 2026-12-02
severity: unknown
cvss: unknown
affected: 1.96.0 - 1.106.2 (kube-apiserver ProxyGroup or standalone k8s-proxy)
fixed: "1.106.3"
class: auth bypass
relevance: medium
summary: "Kubernetes API proxy accepted PROXY protocol headers locally letting local processes forge node identity"
---

# TS-2026-019: Forged source address in Kubernetes API server proxy allows node impersonation via PROXY protocol header

## What happened
The operator's API server proxy honored PROXY protocol headers on its localhost listener, so any local process could claim to be connecting from any tailnet node address. That identity was then passed to kube-apiserver, including for admin nodes. Remote tailnet clients could not do this. The fix ignores PROXY headers and uses the real source address.

## Relevance to nauth
nauth does not parse PROXY protocol at all (no such code in src/server.rs), and the peer address is never an identity. The related exposure is the loopback listener of the upstream from src/upstream.rs, which is why the upstream must verify the JWT from src/gateway/identity.rs.

## References
- https://tailscale.com/security-bulletins#ts-2026-019
