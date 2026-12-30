---
id: GHSA-6833-cxmv-fqjf
project: Hono (@hono/oauth-providers)
category: js-web
published: 2026-08-04
severity: medium
cvss: 4.2 (CVSS v3)
affected: "@hono/oauth-providers <= 0.8.6"
fixed: "@hono/oauth-providers 0.8.7"
class: authentication / authorization logic
relevance: high
summary: "OAuth state and PKCE code verifier are generated with Math.random()"
---

# GHSA-6833-cxmv-fqjf: OAuth state and PKCE code verifier are generated with Math.random()

## What happened
Every provider generated the OAuth state parameter with Math.random(), and the X (Twitter) provider generated its PKCE code_verifier the same way. Math.random() is not a cryptographically secure pseudorandom number generator, so neither value is unpredictable.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/honojs/middleware/security/advisories/GHSA-6833-cxmv-fqjf
- https://github.com/advisories/GHSA-6833-cxmv-fqjf
