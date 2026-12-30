---
id: fusionauth-1-72-0-security-fixes
project: fusionauth
category: identity
published: 2026-12-08
severity: unknown
cvss: unknown
affected: "< 1.72.0"
fixed: "1.72.0"
class: token leak
relevance: medium
summary: "FusionAuth 1.72.0 fixed XSS on hosted logout pages, an API key copy that skipped permission checks, and unmasked registration tokens in audit logs."
---

# fusionauth-1-72-0-security-fixes: Logout page XSS, API key copy permission check and token masking in audit logs

## What happened
Besides the identity provider fixes, 1.72.0 fixed a cross-site scripting bug on the hosted OAuth2 and SAML v2 logout pages, and made copying an API key run the same permission check as creating one, so a less privileged key can no longer copy a more privileged key. It also masks the registration authenticationToken in audit log entries and updates the bundled Java runtime to fix the issue mitigated in 1.71.1.

## Relevance to nauth
Check that no credential reaches logs: tracing calls in src/gateway/auth.rs, src/gateway/oauth.rs and src/admin/ should never record the secret at the end of a `nauth_<kind>_<id><secret>` key, an admin's JWT, the ?auth= query parameter or Authorization headers. `tests/secrets.rs` checks it. Escaping on the consent and error pages is in src/pages.rs. Only `nauth admins add` makes an admin (src/admin/admins.rs), so the privilege-copy case does not apply.

## References
- https://fusionauth.io/docs/release-notes
