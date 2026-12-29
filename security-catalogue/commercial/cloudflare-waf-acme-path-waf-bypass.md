---
id: cloudflare-acme-path-waf-bypass
project: Cloudflare WAF / edge (ACME HTTP-01 handling)
category: commercial
published: 2026-01-19
severity: unknown
cvss: unknown
affected: Cloudflare edge before the October 2025 fix
fixed: Fixed server-side by Cloudflare (no customer action)
class: security control bypass via special path
relevance: high
exploited: "no"
summary: "Requests to the ACME challenge path skipped customer WAF rules and reached the origin when the token belonged to another zone."
---

# cloudflare-acme-path-waf-bypass: WAF features disabled on /.well-known/acme-challenge/ requests

## What happened
Cloudflare turned off WAF processing for requests under /.well-known/acme-challenge/ when the path matched any active challenge token in its system, because it expected to answer those requests itself. If the token belonged to a different zone, the request was still passed to the customer origin, now without WAF rulesets applied. FearsOff reported it through the bug bounty in October 2025; Cloudflare disclosed it on 2026-01-19 after limiting the exemption to valid tokens for the requested hostname. Cloudflare said there was no evidence of malicious use.

## Relevance to nauth
Directly relevant: nauth also has special path prefixes that skip normal authentication (public paths, its own endpoints such as /.well-known/jwks.json, OAuth metadata). Check in src/path.rs and src/auth.rs that an exemption is granted only for the exact route it is meant for, and that a request matching an exempt prefix is never forwarded to the upstream without authentication (for example /auth/login/../private or encoded variants, which src/path.rs refuses with a 400).

## References
- https://blog.cloudflare.com/acme-path-vulnerability/
- https://fearsoff.org/research/cloudflare-acme
