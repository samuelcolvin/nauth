---
id: cloudflare-acme-challenge-path-waf-bypass-2025
project: Cloudflare (HTTP-01 challenge path handling)
category: acme-tls
published: 2026-01-19
severity: unknown
cvss: unknown
affected: Cloudflare-proxied zones; requests to /.well-known/acme-challenge/*
fixed: Fixed by a code change after the 2025-10-13 report; customers needed no action
class: security controls skipped on the challenge path
relevance: high
summary: "Cloudflare's edge disabled WAF features for requests to the ACME challenge path whenever the token matched an active challenge, including one for another zone, and passed the request to the customer's origin unfiltered."
---

# cloudflare-acme-challenge-path-waf-bypass-2025: Cloudflare's edge disabled WAF features for requests to the ACME challenge path whenever the token matched an active challenge, including one for another zone, and passed the request to the customer's origin unfiltered.

## What happened
Researchers from FearsOff reported through Cloudflare's bug bounty on 2025-10-13 that a request whose token matched an active challenge in Cloudflare's system had WAF features disabled. If the token belonged to a zone Cloudflare did not manage directly, the request was passed to the customer origin without WAF ruleset processing. The fix disables the security features only when the request matches a valid HTTP-01 token for that hostname. Cloudflare reported no evidence of malicious exploitation. What a client can do: Never forward a request under /.well-known/acme-challenge/ to the upstream and never exempt that prefix from authentication: answer a known token for this host, and return 404 for everything else.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. The challenge path is special only on the plain HTTP listener, and `server::plain_request` never forwards a request to the application. On the HTTPS listener `/.well-known/acme-challenge/` is an ordinary path: it goes through `path::check` and needs a credential unless the operator made it public. A `GET` for a token nauth does not hold gets a 404, not a redirect, so the authority is not sent on to another listener.

Directly relevant: nauth also has special path prefixes that skip normal authentication (public paths, its own endpoints such as /.well-known/jwks.json, OAuth metadata). Check in src/path.rs and src/gateway/auth.rs that an exemption is granted only for the exact route it is meant for, and that a request matching an exempt prefix is never forwarded to the upstream without authentication (for example /auth/login/../private or encoded variants, which src/path.rs refuses with a 400).

nauth has its own path-based exceptions: `Paths::is_reserved()` in src/config.rs for the paths under `/auth/` and the OAuth /.well-known/ metadata paths, and public paths in src/config.rs. A reserved path is always answered by nauth and never falls through to the proxy (an unknown `/auth/login/` subpath or a suffixed /.well-known/oauth-protected-resource/... path gets nauth's 404 or metadata; the test `reserved_paths_not_proxied` covers it), so the exception cannot become a way to reach the upstream unauthenticated.

## References
- https://blog.cloudflare.com/acme-path-vulnerability/
- https://fearsoff.org/research/cloudflare-acme
