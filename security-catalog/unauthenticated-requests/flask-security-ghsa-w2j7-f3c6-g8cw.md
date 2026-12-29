---
id: GHSA-w2j7-f3c6-g8cw
project: Flask-Security
category: unauthenticated-requests
published: 2026-06-23
severity: medium
cvss: 4.7 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N
affected: Flask-Security <= 5.8.0
fixed: "5.8.1"
class: return url parser differential
relevance: high
summary: "With SECURITY_REDIRECT_ALLOW_SUBDOMAINS, http://evil.com\\.whitelist.com passes the suffix check and browsers go to evil.com."
---

# GHSA-w2j7-f3c6-g8cw: Flask-Security: validate_redirect_url accepts a backslash inside the host when subdomain redirects are allowed

## What happened
validate_redirect_url parses the target with urlsplit, which returns the whole authority including a backslash. Because that authority ends with the allowed domain it is accepted as a subdomain. A browser treats the backslash as the end of the host and goes to the part before it. The percent-encoded backslash works as well. The setting that allows subdomain redirects must be on.

Mechanism: http://evil.com\.whitelist.com or http://evil.com%5C.whitelist.com with SERVER_NAME whitelist.com (host suffix match).

## Relevance to nauth
`login::safe_next` does not parse `next` as a URL and compare hosts, which is where these findings went wrong. It accepts only a value that starts with one `/`, and refuses `//` and `/\` at the start, a backslash or control character anywhere (tab, CR and LF included), and any path that `path::check` refuses: an empty segment, a dot segment, and `%2F`, `%5C` and `%2E` encoded once or twice. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23 with every form the 2026 findings name, now in the unit test `next_only_local_paths`: `///host`, `\/host`, `/%5Chost/`, `/../\host`, `/.//host`, `/.;//host`, `/<TAB>/host`, `/%09/host`, `http:host`, `http:///host`, `/%252Fhost/`, userinfo forms and `javascript:` all become `/`. A request path of those forms gets a 400 before any redirect is built, and the `next` in the 302 is percent-encoded whole, so the `Location` cannot be read as another host.

## References
- https://github.com/pallets-eco/flask-security/security/advisories/GHSA-w2j7-f3c6-g8cw
- https://github.com/advisories/GHSA-w2j7-f3c6-g8cw
