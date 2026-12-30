---
id: TS-2026-017
project: Tailscale
category: identity
published: 2026-10-26
severity: unknown
cvss: unknown
affected: "< 1.104.4 (Serve with TLS and multiple mounts)"
fixed: "1.104.4"
class: auth bypass
relevance: medium
summary: "HTTP/2 streams shared one context so capability headers for one mount leaked into another"
---

# TS-2026-017: HTTP/2 shared context leaks Tailscale-App-Capabilities across Serve mounts

## What happened
With TLS and HTTP/2, Serve kept per-request capability values in a context shared by every stream on the connection. Concurrent streams could race, so a request to one mount could carry the capability header computed for another. Backends authorizing on that header could make the wrong decision. The fix uses a per-request context.

## Relevance to nauth
nauth also serves HTTP/2 and injects identity per request (the Nauth-Jwt-Assertion header from src/gateway/identity.rs, added in src/gateway/auth.rs forward()). Check that the identity and JWT are derived only from the request's own credential and never cached on connection-level state in src/server.rs.

## References
- https://tailscale.com/security-bulletins#ts-2026-017
