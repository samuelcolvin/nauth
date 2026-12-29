---
id: GHSA-43j8-4vp9-fx78
project: VoidAuth (ProxyAuth)
category: path-matching
published: 2026-12-20
severity: high
cvss: unknown
affected: voidauth <= 1.19.4
fixed: ">= 1.19.5"
class: percent-encoded ordinary character in rule match
relevance: high
summary: "VoidAuth compared the raw path with ProxyAuth rules, so /%61dmin matched the wider rule and the backend served /admin."
---

# GHSA-43j8-4vp9-fx78: Percent-encoded ordinary character in rule match in VoidAuth (ProxyAuth)

## What happened
With one ProxyAuth domain for /admin/ and another for /, a user in only the wider group is refused /admin/user_accounts. The same user gets 200 for /%61dmin/user_accounts because VoidAuth compares the raw path. The backend decodes the escape and serves the admin page.

Path form: /%61dmin/user_accounts is compared raw, so the /admin/ ProxyAuth rule misses and the wider / rule applies; the backend decodes %61 to a.

## Relevance to nauth
An `auth:` entry of `site.access` (the `access-rules` branch (pull request 34)) compares the path percent-decoded twice, so `auth:/account/*` covers `/%61ccount/x` and `/%2561ccount/x`, and a later `open:/*` does not open them. An `open:` entry matches only the bytes as written: `/%70ublic/x` is not open under `open:/public/*` and needs a credential. nauth forwards the path as it arrived and never encodes it again. Checked with these forms and by the property `no_spelling_of_a_private_path_is_open` in `tests/properties.rs`. Open: a path encoded three times (`/%252561ccount/x`) is not matched by the `auth:` entry and is open under a later `open:/*`. `known-security-issues.md` lists an upstream that decodes three times.

## References
- https://github.com/voidauth/voidauth/security/advisories/GHSA-43j8-4vp9-fx78
