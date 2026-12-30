---
id: GHSA-8q27-96vx-r652
project: SuperTokens
category: identity
published: 2026-11-09
severity: medium
cvss: 5.3
affected: ">= 6.0.23, < 6.0.25; >= 8.0.6, < 8.0.8; >= 9.0.5, < 9.0.7; >= 9.1.0, < 9.1.7; >= 9.2.0, < 9.2.8; >= 9.3.0, < 9.3.6; >= 10.0.0, < 10.0.9; >= 10.1.0, < 10.1.10; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 6.0.25, 8.0.8, 9.0.7, 9.1.7, 9.2.8, 9.3.6, 10.0.9, 10.1.10, 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: info disclosure
relevance: medium
summary: "SuperTokens Core skipped API-key and IP checks when the appId in the path did not exist, revealing which appIds exist"
---

# GHSA-8q27-96vx-r652: API key and IP checks were skipped for a request under an appId that does not exist, revealing which appIds exist

## What happened

SuperTokens Core's API-key check and IP allow/deny check caught the "app not found" exception and returned without enforcing anything, on the reasoning that a missing app has nothing to protect. Requests for unknown apps therefore reached handlers unauthenticated and got different responses from those for existing apps, letting anyone enumerate appIds.

## Relevance to nauth

The fail-open-on-lookup-error pattern matters for nauth. src/gateway/auth.rs check() returns None on any store error, and the admin API in src/admin/api.rs refuses when the lookup fails because it calls check(); confirm every auth guard in src/admin/api.rs and src/gateway/oauth.rs caller() maps errors to refusal rather than to "nothing to check".

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-8q27-96vx-r652
