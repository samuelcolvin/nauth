---
id: teleport-18-10-1-aws-console-destination-bypass
project: teleport
category: identity
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.1"
class: open redirect
relevance: medium
summary: "Teleport checked AWS Console app destinations with raw string prefix matching instead of parsed hostnames, so a crafted URL could point federation at an attacker host."
---

# teleport-18-10-1-aws-console-destination-bypass: AWS Console federation destination validation bypass

## What happened
For AWS Console application access, Teleport validated the destination URL by checking that the raw string started with an AWS Console prefix. A URL that satisfied the prefix check but parsed to a different host was accepted, so the federated sign-in could be sent to an attacker-controlled server. The fix compares parsed hostnames. It was addressed in private release 18.10.1 and announced in 18.10.7.

## Relevance to nauth
This is the same mistake that breaks redirect validation. nauth parses rather than prefix-matches in src/gateway/oauth.rs redirect_uri_ok() (url::Url::parse, rejects userinfo and fragments) and src/gateway/login.rs safe_next() for post-login redirects; check safe_next() refuses values like //evil.com, /\evil.com and scheme-relative tricks by parsing, not by starts_with('/').

## References
- https://goteleport.com/docs/changelog/
