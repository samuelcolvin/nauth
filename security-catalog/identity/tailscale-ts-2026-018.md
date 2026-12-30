---
id: TS-2026-018
project: Tailscale
category: identity
published: 2026-11-12
severity: unknown
cvss: unknown
affected: "< 1.104.7 (kube-apiserver ProxyGroup or standalone k8s-proxy with acceptRoutes)"
fixed: "1.104.7"
class: auth bypass
relevance: high
summary: "Kubernetes API proxy fell back to client X-Forwarded-For when peer lookup failed allowing node impersonation"
---

# TS-2026-018: X-Forwarded-For fallback in Kubernetes API server proxy allows node impersonation

## What happened
The Kubernetes API server proxy identified callers by their tailnet source address, but when that lookup failed it used the X-Forwarded-For header from the request. Hosts reached through a subnet route always failed the lookup, so they could name any node in the header and be treated as it, including nodes with cluster-admin rights. The fix uses only the connection source address.

## Relevance to nauth
This is the trusting-client-headers class. src/headers.rs removes every incoming X-Forwarded-* and Forwarded header and sets X-Forwarded-For from the socket peer (src/server.rs Peer), and nauth never uses addresses for identity. With `upstream.behind_proxy` (commits 17c07a3 and f186396) the address is the one that the proxy in front gives, or that of the connection if the proxy's header is missing or invalid. The setting must name the right kind of proxy, or a client may choose that address (`known-security-issues.md`). `server::route` answers 403 to any peer that `server::from_the_proxy` does not accept, except for a `GET` of the JWKS from the same machine. Looks handled; keep the tests in headers.rs that assert client values are dropped.

## References
- https://tailscale.com/security-bulletins#ts-2026-018
