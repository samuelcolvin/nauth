---
id: GHSA-4gjh-4r5h-p8fc
project: SuperTokens
category: identity-proxy
published: 2026-10-22
severity: low
cvss: unknown
affected: >= 0.31.0, < 0.31.4; < 0.30.4
fixed: 0.31.4, 0.30.4
class: auth bypass
relevance: low
summary: "supertokens-python: validate_access_token_structure never checked the tId claim of v4 and v5 access tokens because the check sat in a v3-only branch"
---

# GHSA-4gjh-4r5h-p8fc: validate_access_token_structure doesn't check the tId claim of v4 and v5 access tokens

## What happened

In supertokens-python, the structural check that v4 and v5 access tokens carry a string tenant id (tId) was placed inside a branch reached only for v3 tokens, so it never ran. Tokens without a string tId passed and produced sessions with a missing or non-string tenant id. Since tokens must still be signed by the core, which always sets tId, the advisory treats this as defence in depth.

## Relevance to nauth

nauth has no tenants. The general lesson, that a validation hidden in the wrong branch silently never runs, applies to claim checks in src/login.rs google() and to the JWT nauth signs in src/identity.rs; those use the jsonwebtoken Validation with required claims rather than hand-written branches.

## References

- https://github.com/supertokens/supertokens-python/security/advisories/GHSA-4gjh-4r5h-p8fc
