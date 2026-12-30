---
id: VULN-170057
project: cloudflared
category: identity
published: 2026-11-12
severity: unknown
cvss: unknown
affected: "< 2026.11.0"
fixed: "2026.11.0"
class: auth bypass
relevance: high
summary: "cloudflared path normalization for ingress rules ignored semicolon matrix parameters, so /public/.;x/../admin matched a public rule instead of the Access-protected one."
---

# VULN-170057: Access ingress rules bypassed with matrix (semicolon) path parameters

## What happened
cloudflared picks an ingress rule, and so whether Cloudflare Access applies, by matching the request path. Its normalization did not understand semicolon-delimited matrix parameters, so a path like /public/.;x/../admin was cleaned to /public/admin and matched a non-Access /public rule while a backend that strips matrix parameters served /admin. The fix strips parameters from the escaped path before cleaning (so an encoded slash inside a parameter value cannot be turned into a separator) and adds tests for backslashes, trailing dots, repeated slashes and semicolons. Released in 2026.11.0.

## Relevance to nauth
High: nauth refuses literal and encoded dot segments in src/path.rs `check`, and a segment like ..; or .;x too, because after the dots a segment may go on only with a letter, a digit or one of `._-~`. So /public/..;/admin gets a 400 and never reaches a Java (Tomcat, Jetty, Spring) upstream that would resolve it to /admin. The cloudflared cases are in the tests of src/path.rs. `server::route` makes the check before src/access.rs `Access::is_open` compares the path with `site.access`, and before `Token::allows` in src/gateway/model.rs compares it with the paths of a token or link.

## References
- https://github.com/cloudflare/cloudflared/blob/master/RELEASE_NOTES
- https://github.com/cloudflare/cloudflared/commit/3106f9499d6a23e2f87ec5267eb4771b507a4d1f
