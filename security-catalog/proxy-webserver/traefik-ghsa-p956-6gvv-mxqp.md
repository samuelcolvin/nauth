---
id: GHSA-p956-6gvv-mxqp
project: traefik
category: proxy-webserver
published: 2026-11-12
severity: high
cvss: 7
affected: v2 <= v2.11.61; v3 >= v3.0.0, <= v3.7.17; v3 >= v3.8.0-rc.1, <= v3.8.0-rc.1
fixed: v2.11.62, v3.7.18, v3.8.0-rc.2
class: auth bypass (connection-bound credential reuse)
relevance: medium
summary: "Incomplete fix for GHSA-hrpp-p4fc-wwf8: NTLM/Negotiate credentials in Proxy-Authorization still use the shared ForwardAuth pool"
---

# GHSA-p956-6gvv-mxqp: Incomplete fix for GHSA-hrpp-p4fc-wwf8 allows ForwardAuth NTLM authentication bypass via Proxy-Authorization

## What happened
The fix for GHSA-hrpp-p4fc-wwf8 sent ForwardAuth subrequests carrying a connection-bound credential (NTLM, Negotiate) on a dedicated auth-server connection, but only looked for the credential in Authorization. ForwardAuth also forwards Proxy-Authorization, and a credential there still went through the pool shared by all clients. An unauthenticated client could reuse an auth-server connection another user had authenticated, get that user's identity back through authResponseHeaders, and reach the backend as them.

## Relevance to nauth
nauth has no ForwardAuth subrequest, and it strips both Authorization (to_upstream) and Proxy-Authorization (HOP_BY_HOP) in src/headers.rs before the shared pool in src/gateway/proxy.rs. The lesson for nauth is that every credential-bearing header must be covered by the same rule; a test that both are removed on the way upstream would guard against a regression.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-p956-6gvv-mxqp
- https://github.com/advisories/GHSA-p956-6gvv-mxqp
- https://github.com/traefik/traefik/releases/tag/v2.11.62
- https://github.com/traefik/traefik/releases/tag/v3.7.18
- https://github.com/traefik/traefik/releases/tag/v3.8.0-rc.2
