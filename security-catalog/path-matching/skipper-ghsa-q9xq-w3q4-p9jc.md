---
id: GHSA-q9xq-w3q4-p9jc
project: Skipper
category: path-matching
published: 2026-11-09
severity: critical
cvss: 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N
affected: github.com/zalando/skipper >= 0.18.0, <= 0.28.73
fixed: v0.28.74
class: raw request target passed to OPA policy
relevance: medium
summary: "Skipper's opaAuthorizeRequest gave OPA the raw request target, so one extra slash turned a policy deny into an allow."
---

# GHSA-q9xq-w3q4-p9jc: Raw request target passed to OPA policy in Skipper

## What happened
The filter passes the unnormalised request target to the Rego policy. A policy that denies a path by comparing it does not match the variant with an added slash. The reporter demonstrated the decision changing from deny to allow with a single extra character.

Path form: One extra slash in the path: opaAuthorizeRequest gives the Rego policy the raw request target, so a deny rule on the path does not match.

## Relevance to nauth
nauth answers 400 for a path with an empty segment (`//admin`, `/a//b`), so it never matches or forwards one (`path::check`); one slash at the end is allowed. A request target that starts with `//` is refused the same way and is not read as an authority. Checked on the `access-rules` branch (pull request 34): `//account/x`, `/account//x` and `/public//admin` are refused, by the function and by a running nauth. An application whose URLs have empty segments cannot be put behind nauth.

## References
- https://github.com/zalando/skipper/security/advisories/GHSA-q9xq-w3q4-p9jc
