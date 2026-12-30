---
id: ISTIO-SECURITY-2026-011 loopback jwksUri (no CVE or GHSA)
project: Istio
category: proxy-webserver
published: 2026-12-17
severity: unknown
cvss: unknown
affected: 1.32.0 to 1.32.1, 1.31.0 to 1.31.5, 1.30.0 to 1.30.9
fixed: 1.32.2, 1.31.6, 1.30.10
class: SSRF (JWKS fetch to loopback)
relevance: medium
summary: "istiod could still fetch jwksUri targets on loopback, reaching localhost-trusted endpoints such as its own debug handlers; loopback is now blocked by default"
---

# ISTIO-SECURITY-2026-011 (loopback jwksUri): istiod fetches loopback jwksUri targets

## What happened
Bulletin ISTIO-SECURITY-2026-011 lists, without a CVE, GHSA or score, that istiod would fetch a RequestAuthentication jwksUri pointing at a loopback address. That let a user reach endpoints that trust localhost callers, such as istiod's debug endpoints. Loopback targets are now blocked by default. It follows the earlier SSRF fix CVE-2026-41413.

## Relevance to nauth
nauth itself serves its JWKS on loopback for the child process (src/server.rs exempts GET /.well-known/jwks.json from the host check, and src/cli.rs passes a loopback URL), and it fetches only the operator-configured Google keys_url (src/gateway/login.rs). No user can steer nauth's outbound fetches, but nauth endpoints should not grant extra trust to loopback callers beyond the public JWKS.

## References
- https://istio.io/latest/news/security/istio-security-2026-011/
