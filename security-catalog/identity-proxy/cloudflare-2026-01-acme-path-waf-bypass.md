---
id: cloudflare-2026-01-acme-path-waf-bypass
project: cloudflare
category: identity-proxy
published: 2026-01-19
severity: unknown
cvss: unknown
affected: Cloudflare edge (hosted)
fixed: patched by Cloudflare, no customer action
class: auth bypass
relevance: medium
summary: "Requests to /.well-known/acme-challenge/ with a token from another zone made Cloudflare disable WAF features and pass the request to the origin."
---

# cloudflare-2026-01-acme-path-waf-bypass: WAF disabled on ACME HTTP-01 challenge paths

## What happened
Cloudflare answers ACME HTTP-01 challenges on /.well-known/acme-challenge/ and disables WAF features for those requests so certificate validation is not blocked. The logic switched the WAF off whenever the token matched any active challenge, even one belonging to a different zone, and then forwarded the request to the customer origin without WAF processing. The fix only disables those features when the token is a valid challenge for that hostname and Cloudflare serves the answer itself. It was reported by FearsOff through the bug bounty in October 2025 and disclosed in January 2026.

## Relevance to nauth
nauth has its own path-based exceptions: `Paths::is_reserved()` in src/config.rs for the paths under `/auth/` and the OAuth /.well-known/ metadata paths, and public paths in src/config.rs. A reserved path is always answered by nauth and never falls through to the proxy (an unknown `/auth/login/` subpath or a suffixed /.well-known/oauth-protected-resource/... path gets nauth's 404 or metadata; the test `reserved_paths_not_proxied` covers it), so the exception cannot become a way to reach the upstream unauthenticated.

## References
- https://blog.cloudflare.com/acme-path-vulnerability/
