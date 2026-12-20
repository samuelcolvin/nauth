---
id: GHSA-h395-gr6q-cpjc, CVE-2026-25537
project: jsonwebtoken
category: nauth-dependency
published: 2026-02-03
severity: medium
cvss: unknown
affected: <10.3.0
fixed: 10.3.0
class: JWT claim validation bypass
relevance: medium
summary: "jsonwebtoken before 10.3.0 skipped exp/nbf checks when the claim had the wrong JSON type; locked 12.0.0 is fixed"
---

# GHSA-h395-gr6q-cpjc: Type confusion in claim validation lets wrongly typed exp/nbf skip checks

## What happened
If `exp` or `nbf` arrived with the wrong JSON type (for example a string), jsonwebtoken marked it as failed-to-parse and then treated it as absent, so the time check was skipped unless the claim was listed in `required_spec_claims`. A holder of a validly signed token with such a claim could bypass expiry or not-before checks. Fixed in 10.3.0.

## Relevance to nauth
jsonwebtoken 12.0.0 is locked and fixed. nauth verifies provider ID tokens with RS256 and sets required claims exp, iss, aud and sub (src/login.rs), which would also have blocked this. (Locked version: 12.0.0.)

## References
- https://github.com/Keats/jsonwebtoken/security/advisories/GHSA-h395-gr6q-cpjc
- https://nvd.nist.gov/vuln/detail/CVE-2026-25537
- https://github.com/Keats/jsonwebtoken/commit/abbc3076742c4161347bc6b8bf4aa5eb86e1dc01
- https://github.com/Keats/jsonwebtoken
- https://github.com/advisories/GHSA-h395-gr6q-cpjc
- https://osv.dev/vulnerability/GHSA-h395-gr6q-cpjc
