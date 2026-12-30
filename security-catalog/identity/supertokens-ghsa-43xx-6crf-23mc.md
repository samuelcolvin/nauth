---
id: GHSA-43xx-6crf-23mc
project: SuperTokens
category: identity
published: 2026-10-22
severity: high
cvss: 8.8
affected: ">= 0.31.0, < 0.31.4; >= 0.30.0, < 0.30.4; >= 0.16.0, < 0.29.3"
fixed: 0.31.4, 0.30.4, 0.29.3
class: privilege escalation
relevance: high
summary: "supertokens-python: dashboard write restriction checked whether the raw URL including query string ended with the sign-out path, so ?x=/api/signout bypassed it"
---

# GHSA-43xx-6crf-23mc: Dashboard admins write restriction bypassed by a query string (?x=/api/signout)

## What happened

The supertokens-python user management dashboard allowed non-admin dashboard users write access only to sign-out and analytics, deciding this by testing whether the request URL ended with those paths (should_allow_access). The URL tested included the query string while routing used the normalized path, so appending ?x=/api/signout to any write endpoint passed the exemption and reached the real handler. Non-admin dashboard users, or everyone in read-only mode, could change passwords, delete users and perform every other dashboard write.

## Relevance to nauth

This is the classic mismatch between what an authorization rule matches and what the router dispatches. In nauth, src/gateway/auth.rs proxy() and Config::is_public()/public_match() in src/config.rs, link_matches() in src/gateway/auth.rs and is_reserved() in src/path.rs all work on req.uri().path() (query excluded) after path::check() in src/server.rs refuses non-normal paths, and the upstream receives the same path. Worth keeping a test that a query string containing a public path never makes a request public.

## References

- https://github.com/supertokens/supertokens-python/security/advisories/GHSA-43xx-6crf-23mc
