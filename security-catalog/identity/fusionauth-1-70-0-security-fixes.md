---
id: fusionauth-1-70-0-security-fixes
project: fusionauth
category: identity
published: 2026-10-28
severity: unknown
cvss: unknown
affected: "< 1.70.0"
fixed: "1.70.0"
class: multiple
relevance: low
summary: "FusionAuth 1.70.0 fixed a large number of unspecified security issues in SAML, tenant isolation, MFA, identity provider login and linking, and HTTP handling."
---

# fusionauth-1-70-0-security-fixes: Multiple fixes in SAML, tenant isolation, MFA, identity provider login and request handling

## What happened
The 1.70.0 release notes say it fixes a large number of security issues and recommend updating as soon as possible. They list them only by area: SAML v2 response handling, tenant isolation for tenant-scoped API keys and the Tenant Manager, MFA and passkey enrollment, identity provider login and linking, Prime MVC and java-http request handling, and theme and Admin UI rendering. No individual details are published.

## Relevance to nauth
Only the identity provider login and linking area overlaps with nauth: src/gateway/login.rs admit() matches users by verified email, so check that an unverified provider email can never link to or create an account. The other areas (SAML, tenants, MFA, templating) do not exist in nauth.

## References
- https://fusionauth.io/docs/release-notes
