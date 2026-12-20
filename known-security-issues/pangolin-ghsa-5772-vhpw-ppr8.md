---
id: GHSA-5772-vhpw-ppr8
project: Pangolin
category: identity-proxy
published: 2026-11-19
severity: high
cvss: 7.5
affected: < 1.27.0
fixed: 1.27.0
class: info disclosure
relevance: low
summary: "Unauthenticated lookup-user endpoint rate-limited by looked-up identifier, allowing account enumeration from one IP"
---

# GHSA-5772-vhpw-ppr8: `/auth/lookup-user` rate limit keyed by the looked-up identifier allows unauthenticated account enumeration

## What happened

Pangolin's lookup-user endpoint reports whether an account exists and was rate-limited per identifier rather than per caller. A single client could therefore enumerate the whole user directory.

## Relevance to nauth

nauth has no username lookup or password login; sign-in goes through Google/GitHub (src/login.rs). The related check is that the rate limits on token and register in src/oauth.rs are keyed by the socket peer, not by a value the attacker varies.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-5772-vhpw-ppr8
