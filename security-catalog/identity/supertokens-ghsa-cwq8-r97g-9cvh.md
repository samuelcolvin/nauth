---
id: GHSA-cwq8-r97g-9cvh
project: SuperTokens
category: identity
published: 2026-10-22
severity: high
cvss: 8.8
affected: ">= 24.0.0, < 24.0.4; >= 23.0.0, < 23.1.1; >= 15.2.0, < 22.1.2"
fixed: 24.0.4, 23.1.1, 22.1.2
class: privilege escalation
relevance: high
summary: "supertokens-node: dashboard write restriction checked whether the raw URL including query string ended with the sign-out path, so ?x=/api/signout bypassed it"
---

# GHSA-cwq8-r97g-9cvh: Dashboard admins write restriction bypassed by a query string (?x=/api/signout)

## What happened

The supertokens-node user management dashboard allowed non-admin dashboard users write access only to sign-out and analytics, deciding this by testing whether the request URL ended with those paths (shouldAllowAccess). The URL tested included the query string while routing used the normalized path, so appending ?x=/api/signout to any write endpoint passed the exemption and reached the real handler. Non-admin dashboard users, or everyone in read-only mode, could change passwords, delete users and perform every other dashboard write.

## Relevance to nauth

This is the classic mismatch between what an authorization rule matches and what the router dispatches. In nauth, src/gateway/auth.rs proxy() and Config::is_public()/public_match() in src/config.rs, link_matches() in src/gateway/auth.rs and is_reserved() in src/path.rs all work on req.uri().path() (query excluded) after path::check() in src/server.rs refuses non-normal paths, and the upstream receives the same path. Worth keeping a test that a query string containing a public path never makes a request public.

## References

- https://github.com/supertokens/supertokens-node/security/advisories/GHSA-cwq8-r97g-9cvh
