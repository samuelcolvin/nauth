---
id: GHSA-wpqf-h9rq-rg73
project: Clerk SDKs
category: identity
published: 2026-11-12
severity: medium
cvss: 5.4 (CVSS v3)
affected: "@clerk/backend >= 3.0.0, <= 3.27.0; @clerk/backend >= 1.0.0, <= 2.33.8; @clerk/backend < 1.0.0"
fixed: "@clerk/backend unknown; @clerk/backend unknown; @clerk/backend unknown"
class: authentication / authorization logic
relevance: high
summary: "@clerk/backend: OIDC ID tokens accepted as session tokens"
---

# GHSA-wpqf-h9rq-rg73: @clerk/backend: OIDC ID tokens accepted as session tokens

## What happened
authenticateRequest() and verifyToken() in @clerk/backend could accept an OIDC ID token as a session token. Clerk issues ID tokens to OAuth clients that are granted the openid scope, and signs them with the same instance key as session tokens. A third-party OAuth client that a user approved could send that user's ID token to any other application on the same Clerk instance and be authenticated as that user, with access beyond the scopes the user granted.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/clerk/javascript/security/advisories/GHSA-wpqf-h9rq-rg73
- https://github.com/advisories/GHSA-wpqf-h9rq-rg73
