---
id: GHSA-j7gq-v6c3-938j
project: heimdall
category: path-matching
published: 2026-08-05
severity: high
cvss: 7.8 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:N
affected: github.com/dadrus/heimdall <= 0.17.18
fixed: "0.17.19"
class: percent-encoded unreserved characters not canonicalised
relevance: high
summary: "heimdall matched routes on paths with percent-encoded unreserved characters as sent, so /%61dmin-style paths hit a broader rule."
---

# GHSA-j7gq-v6c3-938j: Percent-encoded unreserved characters not canonicalised in heimdall

## What happened
heimdall selects routes from the percent-encoded form of the path without first decoding unreserved characters. %61 and a name the same resource. An attacker encodes characters of a protected path, heimdall matches a less restrictive route, and the upstream decodes and serves the protected path. Proxy mode and both decision APIs are affected.

Path form: Encoding an unreserved character, for example %61 for a, in a protected path makes heimdall match a broader route while the upstream decodes it to the protected path.

## Relevance to nauth
An `auth:` entry of `site.access` (the `access-rules` branch (pull request 34)) compares the path percent-decoded twice, so `auth:/account/*` covers `/%61ccount/x` and `/%2561ccount/x`, and a later `open:/*` does not open them. An `open:` entry matches only the bytes as written: `/%70ublic/x` is not open under `open:/public/*` and needs a credential. nauth forwards the path as it arrived and never encodes it again. Checked with these forms and by the property `no_spelling_of_a_private_path_is_open` in `tests/properties.rs`. Open: a path encoded three times (`/%252561ccount/x`) is not matched by the `auth:` entry and is open under a later `open:/*`. `known-security-issues.md` lists an upstream that decodes three times.

## References
- https://github.com/dadrus/heimdall/security/advisories/GHSA-j7gq-v6c3-938j
