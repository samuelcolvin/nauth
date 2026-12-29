---
id: TS-2026-013
project: Tailscale
category: identity-proxy
published: 2026-10-21
severity: unknown
cvss: unknown
affected: devices whose OS store still trusts the compromised eMudhra intermediates (versions before 1.104.2)
fixed: "1.104.2"
class: certificate trust
relevance: low
summary: "Eight compromised eMudhra intermediate CAs could issue certificates for any domain"
---

# TS-2026-013: Compromised eMudhra TLS intermediate certificates

## What happened
Eight eMudhra intermediate certificates were compromised, so an attacker could mint certificates for domains they do not own and devices trusting those intermediates would accept them. Tailscale moved its own services and built with a Go release that distrusts them regardless of the system store. Users were told to upgrade.

## Relevance to nauth
nauth makes outbound TLS calls (Google/GitHub sign-in, object store) using the operating system verifier per src/tls.rs, so it inherits whatever the host trusts. A rogue certificate for the provider token endpoint would matter, but this is a host trust-store issue rather than a nauth code path.

## References
- https://tailscale.com/security-bulletins#ts-2026-013
