---
id: GHSA-5cfh-hv76-qvwv
project: OWASP Coraza WAF (HTTP middleware)
category: path-matching
published: 2026-12-16
severity: medium
cvss: 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N
affected: github.com/corazawaf/coraza/v3 >= 3.0.0, <= 3.8.1
fixed: "3.8.2"
class: leading double slash read as authority
relevance: medium
summary: "Coraza's HTTP middleware rebuilt a path starting with // as an absolute URI, so REQUEST_URI held a different path from the one served."
---

# GHSA-5cfh-hv76-qvwv: Leading double slash read as authority in OWASP Coraza WAF (HTTP middleware)

## What happened
The middleware rebuilds the request URI from Request.URL before passing it to the transaction. A path that starts with // is then parsed with its first segment as the host. REQUEST_URI, REQUEST_FILENAME and derived variables hold a different path from the one the backend serves, so path rules miss.

Path form: An origin-form request target whose path starts with // is rebuilt from Request.URL and read as a network-path reference, so the first path segment becomes a host.

## Relevance to nauth
nauth answers 400 for a path with an empty segment (`//admin`, `/a//b`), so it never matches or forwards one (`path::check`); one slash at the end is allowed. A request target that starts with `//` is refused the same way and is not read as an authority. Checked on the `access-rules` branch (pull request 34): `//account/x`, `/account//x` and `/public//admin` are refused, by the function and by a running nauth. An application whose URLs have empty segments cannot be put behind nauth.

## References
- https://github.com/corazawaf/coraza/security/advisories/GHSA-5cfh-hv76-qvwv
