---
id: GHSA-4ppr-m64c-mjv3
project: SuperTokens
category: identity
published: 2026-11-09
severity: low
cvss: 2.7
affected: ">= 10.1.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: IDOR
relevance: low
summary: "SuperTokens Core WebAuthn recovery API resolved users by app rather than tenant, so an API-key holder could issue a recovery token via another tenant"
---

# GHSA-4ppr-m64c-mjv3: WebAuthn account-recovery API resolved the target user by app instead of tenant, so an API-key holder could issue a recovery token through another tenant

## What happened

SuperTokens Core's WebAuthn recovery-token endpoints loaded the target user with an app-scoped lookup and did not check membership of the tenant in the request path. A caller with the app's API key could create and redeem a recovery token for a tenant-B user through tenant A's path. The API key is app-wide, which limited the extra exposure.

## Relevance to nauth

nauth has no tenants and no account recovery; not applicable beyond the general rule in src/admin/api.rs and src/gateway/manage.rs that the admin API acts on one site.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-4ppr-m64c-mjv3
