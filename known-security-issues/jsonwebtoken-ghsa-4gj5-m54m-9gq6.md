---
id: GHSA-4gj5-m54m-9gq6
project: jsonwebtoken
category: nauth-dependency
published: 2026-11-13
severity: medium
cvss: unknown
affected: <= 11.0.0
fixed: unknown (advisory lists no patched version; 12.0.0 source rejects wrongly typed aud/iss/sub)
class: JWT claim validation bypass
relevance: medium
summary: "jsonwebtoken <= 11.0.0 skipped aud/iss/sub checks when those claims had the wrong JSON type; locked 12.0.0 is not in the affected range"
---

# GHSA-4gj5-m54m-9gq6: Wrongly typed aud, iss or sub claims skip validation (incomplete fix of GHSA-h395)

## What happened
The fix for GHSA-h395-gr6q-cpjc only covered `exp` and `nbf`. When `aud`, `iss` or `sub` had an unexpected JSON type (for example a number), validation fell through and the configured audience, issuer or subject check was skipped, so a token signed for one service could be accepted by another. The advisory lists versions up to 11.0.0 as affected and gives no patched version.

## Relevance to nauth
jsonwebtoken 12.0.0 is locked; the advisory range (<= 11.0.0) excludes it and the 12.0.0 source rejects FailedToParse for these claims. nauth also lists aud, iss and sub in required_spec_claims when validating provider ID tokens, which blocks this path. (Locked version: 12.0.0.)

## References
- https://github.com/Keats/jsonwebtoken/security/advisories/GHSA-4gj5-m54m-9gq6
