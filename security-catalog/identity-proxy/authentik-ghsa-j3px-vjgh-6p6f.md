---
id: GHSA-j3px-vjgh-6p6f
project: authentik
category: identity-proxy
published: 2026-11-25
severity: high
cvss: 8.7
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: auth bypass
relevance: high
summary: "authentik proxy providers matched Unauthenticated Paths without normalising the path as the protected app does, so crafted paths reached protected resources."
---

# GHSA-j3px-vjgh-6p6f: Authentication bypass in proxy providers via path normalization differential

## What happened
Proxy providers compared requests against Unauthenticated Paths or URLs using the raw path, while the protected application normalised it differently. Any pattern broader than an exact path could be abused so that a path counted as public to authentik but resolved to a protected resource upstream, with the original method preserved.

## Relevance to nauth
This is exactly nauth public-path matching. src/config.rs public_match does prefix matching on the raw path, which is safe only because src/server.rs route first runs src/path.rs check and refuses dot segments, encoded separators, empty segments and backslashes. Remaining items to review: case and percent-encoding of ordinary characters (e.g. /Public/ or /%70ublic/ reaching an upstream that decodes or folds case), and ;-parameters (/public;/../admin is refused only via the dot-segment rule).

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-j3px-vjgh-6p6f
