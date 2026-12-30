---
id: GHSA-4gh4-865v-mvp9
project: SuperTokens
category: identity
published: 2026-11-09
severity: medium
cvss: 5.9
affected: ">= 10.0.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: token leak
relevance: medium
summary: "SuperTokens Core bulk import error messages included imported plain-text passwords, hashes and TOTP secrets, which were logged and stored"
---

# GHSA-4gh4-865v-mvp9: Bulk import error messages contain imported users' passwords, password hashes and TOTP secrets, which are logged and stored

## What happened

SuperTokens Core's bulk import APIs built error messages from objects whose string form contained the plain-text password or password hash, and included TOTP secrets and raw database errors with bound values. These messages went to the error log, to OpenTelemetry log exports when configured, and into the bulk import table readable through the API. Anyone with access to logs or that table could read the imported secrets.

## Relevance to nauth

The pattern to watch in nauth is secrets reaching tracing output via Debug/Display of structs or error strings. Credentials are only stored as HMACs (src/gateway/keys.rs, src/crypto.rs), config Debug is tested to hide secrets (src/config.rs debug_has_no_secrets), and logging calls in src/gateway/oauth.rs, src/gateway/login.rs and src/admin/api.rs log ids and errors, but provider error strings from exchange() in src/gateway/login.rs and store errors are logged verbatim and are worth checking for request bodies.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-4gh4-865v-mvp9
