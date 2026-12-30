---
id: GHSA-5w68-77r2-r64c
project: traefik
category: proxy-webserver
published: 2026-08-21
severity: critical
cvss: 9.3
affected: v2 <= v2.11.54; v3 >= v3.0.0, <= v3.7.10
fixed: v2.11.55, v3.7.11
class: auth bypass
relevance: medium
summary: "Complete authentication bypass in the `digestAuth` middleware"
---

# GHSA-5w68-77r2-r64c: Complete authentication bypass in the `digestAuth` middleware

## What happened
For a username not in the configured list, Traefik's digestAuth secret provider returned an empty string rather than signaling "no such user", and the digest library accepted that empty string as the user's HA1. Every other input to the digest is known to the client, so any unauthenticated client could compute a valid response for an arbitrary username with no password and pass any digestAuth-protected route, including the dashboard.

## Relevance to nauth
nauth has no Digest auth, but the class (lookup of an unknown credential yielding an empty secret that then verifies) is worth keeping in mind for src/gateway/auth.rs check() and the key and token lookups in src/gateway/keys.rs and src/crypto.rs: a missing record must end in rejection, never in a comparison against an empty or default value.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-5w68-77r2-r64c
- https://github.com/advisories/GHSA-5w68-77r2-r64c
