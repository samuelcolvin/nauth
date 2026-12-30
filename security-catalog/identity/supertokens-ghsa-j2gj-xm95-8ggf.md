---
id: GHSA-j2gj-xm95-8ggf
project: SuperTokens
category: identity
published: 2026-11-09
severity: high
cvss: 7.4
affected: ">= 4.5.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: auth bypass
relevance: low
summary: "SuperTokens Core TOTP checks raced under concurrency and were stored per tenant, allowing code reuse and extra guesses, and re-verify skipped the code check"
---

# GHSA-j2gj-xm95-8ggf: TOTP verification: concurrent and cross-tenant requests bypass replay protection and the attempt limit, and device verification skips the code check

## What happened

SuperTokens Core's TOTP verification read used codes and failure counts without serializing concurrent requests under READ COMMITTED, so a burst could reuse one code or exceed the attempt limit. Used codes and attempts were stored per tenant while devices were app-wide, so a code reused across tenants passed and each tenant had its own limit. Verifying an already-verified device returned OK without checking the code.

## Relevance to nauth

nauth has no TOTP or MFA. The concurrency lesson applies to its single-use credentials: authorization codes and refresh tokens are consumed through Store::consume in src/store.rs, which uses a conditional write (or create-if-absent marker locally) so exactly one concurrent caller wins, with a race test; rate limits on token and register in src/gateway/oauth.rs are in-process only.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-j2gj-xm95-8ggf
