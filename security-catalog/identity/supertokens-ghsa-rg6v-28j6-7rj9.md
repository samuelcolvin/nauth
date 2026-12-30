---
id: GHSA-rg6v-28j6-7rj9
project: SuperTokens
category: identity
published: 2026-11-09
severity: high
cvss: 8.1
affected: ">= 6.0.23, < 6.0.25; >= 8.0.6, < 8.0.8; >= 9.0.5, < 9.0.7; >= 9.1.0, < 9.1.7; >= 9.2.0, < 9.2.8; >= 9.3.0, < 9.3.6; >= 10.0.0, < 10.0.9; >= 10.1.0, < 10.1.10; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 6.0.25, 8.0.8, 9.0.7, 9.1.7, 9.2.8, 9.3.6, 10.0.9, 10.1.10, 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: auth bypass
relevance: medium
summary: "SuperTokens Core skipped API-key and IP checks for an existing app that briefly failed to resolve during a tenant list refresh"
---

# GHSA-rg6v-28j6-7rj9: API-key and IP checks are skipped for an existing app while the core refreshes its tenant list, allowing unauthenticated requests

## What happened

SuperTokens Core's API-key and IP checks returned without enforcing when the app lookup threw not-found. During a tenant refresh, the shared set of connection URI domains was cleared and refilled, so a real app could briefly appear missing. A request in that window passed both checks with no key and then ran against the real app, because the handler resolved the app again afterwards.

## Relevance to nauth

The fail-open plus time-of-check versus time-of-use lesson applies to nauth's credential and admin checks. src/gateway/auth.rs check() fails closed on store errors and misses; also confirm signing-key reloads in src/gateway/identity.rs and config/admin reloads swap atomically rather than clearing then refilling, and that admin authorization in src/admin/api.rs treats lookup errors as refusal.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-rg6v-28j6-7rj9
