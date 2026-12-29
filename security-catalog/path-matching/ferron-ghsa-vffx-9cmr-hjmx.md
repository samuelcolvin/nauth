---
id: GHSA-vffx-9cmr-hjmx
project: Ferron
category: path-matching
published: 2026-12-24
severity: medium
cvss: unknown
affected: ferron >= 3.0.0-beta.1, <= 3.0.0-rc.9
fixed: 3.0.0-rc.10
class: conditional matcher on raw encoded path
relevance: high
summary: "Ferron's conditional matchers read the raw encoded path while file serving decoded it, so percent-encoding any character bypassed deny rules."
---

# GHSA-vffx-9cmr-hjmx: Conditional matcher on raw encoded path in Ferron

## What happened
The if/match conditional matchers use the still percent-encoded request path. Static file serving decodes the same path. A documented deny rule is bypassed by encoding one character of the protected path, and the file is served.

Path form: /%63onfig/db.yaml does not match a deny rule on request.uri.path, which is read from the raw percent-encoded URI, yet the decoded file config/db.yaml is served.

## Relevance to nauth
An `auth:` entry of `site.access` (the `access-rules` branch (pull request 34)) compares the path percent-decoded twice, so `auth:/account/*` covers `/%61ccount/x` and `/%2561ccount/x`, and a later `open:/*` does not open them. An `open:` entry matches only the bytes as written: `/%70ublic/x` is not open under `open:/public/*` and needs a credential. nauth forwards the path as it arrived and never encodes it again. Checked with these forms and by the property `no_spelling_of_a_private_path_is_open` in `tests/properties.rs`. Open: a path encoded three times (`/%252561ccount/x`) is not matched by the `auth:` entry and is open under a later `open:/*`. `known-security-issues.md` lists an upstream that decodes three times.

## References
- https://github.com/ferronweb/ferron/security/advisories/GHSA-vffx-9cmr-hjmx
