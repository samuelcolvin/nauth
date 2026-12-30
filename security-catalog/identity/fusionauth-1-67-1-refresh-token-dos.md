---
id: fusionauth-1-67-1-refresh-token-dos
project: fusionauth
category: identity
published: 2026-06-08
severity: unknown
cvss: unknown
affected: 1.2.0 - 1.67.0
fixed: "1.67.1"
class: DoS
relevance: medium
summary: "FusionAuth let refresh tokens pile up without limit for a user, eventually causing out-of-memory errors and 500 responses, a denial of service."
---

# fusionauth-1-67-1-refresh-token-dos: Unbounded refresh token accumulation causing out-of-memory

## What happened
Refresh tokens could accumulate without any bound, and loading them eventually ran FusionAuth out of memory and returned 500 errors. The vendor recommends updating especially where self-service registration is enabled, since anyone could then create users and tokens. The bug dates back to 1.2.0 and is fixed in 1.67.1.

## Relevance to nauth
nauth refresh tokens rotate per family in src/gateway/oauth.rs, and dynamic client registration lets anyone create clients, up to `limits.registered_clients`. Check that expired and used refresh tokens and abandoned DCR clients are removed by src/gateway/sweep.rs, and that nothing loads all tokens for a user or client into memory (for example admin listings in src/gateway/manage.rs or revoke_family()).

## References
- https://fusionauth.io/docs/release-notes
