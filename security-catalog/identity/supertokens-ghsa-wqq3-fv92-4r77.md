---
id: GHSA-wqq3-fv92-4r77
project: SuperTokens
category: identity
published: 2026-11-09
severity: high
cvss: 7.7
affected: ">= 9.1.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: info disclosure
relevance: medium
summary: "SuperTokens Core dashboard core-config API returned database password, connection URI credentials and Firebase signer key to any dashboard user"
---

# GHSA-wqq3-fv92-4r77: Dashboard core-config API returns the database password, the connection URI credentials and the Firebase signer key to any dashboard user

## What happened

The core-config API used by the user management dashboard returned each configuration field's live value. The Firebase scrypt signer key was not marked hidden, and the PostgreSQL plugin listed its user, password and full connection URI. The Node and Python SDKs exposed this to every signed-in dashboard user, including non-admins.

## Relevance to nauth

nauth's admin API (src/admin/api.rs, src/gateway/manage.rs) has a single admin role; check that no endpoint returns config or secrets such as NAUTH_SECRET, provider client secrets, store keys or the Logfire token, and that signing key listings expose only public JWKs. Config Debug already redacts secrets (test in src/config.rs).

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-wqq3-fv92-4r77
