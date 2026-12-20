---
id: VULN-170057
project: cloudflared
category: identity-proxy
published: 2026-11-12
severity: unknown
cvss: unknown
affected: < 2026.11.0
fixed: 2026.11.0
class: auth bypass
relevance: high
summary: "cloudflared path normalisation for ingress rules ignored semicolon matrix parameters, so /public/.;x/../admin matched a public rule instead of the Access-protected one."
---

# VULN-170057: Access ingress rules bypassed with matrix (semicolon) path parameters

## What happened
cloudflared picks an ingress rule, and so whether Cloudflare Access applies, by matching the request path. Its normalisation did not understand semicolon-delimited matrix parameters, so a path like /public/.;x/../admin was cleaned to /public/admin and matched a non-Access /public rule while a backend that strips matrix parameters served /admin. The fix strips parameters from the escaped path before cleaning (so an encoded slash inside a parameter value cannot be turned into a separator) and adds tests for backslashes, trailing dots, repeated slashes and semicolons. Released in 2026.11.0.

## Relevance to nauth
High: I checked src/path.rs check() and src/config.rs public_match(). nauth refuses literal and encoded dot segments, but a segment like ..; or .;x is not equal to . or .., so /public/..;/admin passes check() and public_match("/public/", ...) treats it as public; a Java (Tomcat, Jetty, Spring) or other upstream that strips ;params would resolve it to /admin. Consider refusing segments that become . or .. once a ;suffix is removed (or refusing ; in segments entirely), and add the cloudflared test cases to path.rs tests; src/auth.rs link_matches() has the same prefix exposure for temporary links.

## References
- https://github.com/cloudflare/cloudflared/blob/master/RELEASE_NOTES
- https://github.com/cloudflare/cloudflared/commit/3106f9499d6a23e2f87ec5267eb4771b507a4d1f
