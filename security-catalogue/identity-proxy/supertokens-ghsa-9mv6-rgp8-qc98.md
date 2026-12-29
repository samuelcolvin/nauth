---
id: GHSA-9mv6-rgp8-qc98
project: SuperTokens
category: identity-proxy
published: 2026-11-09
severity: high
cvss: 7.4
affected: ">= 9.1.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: auth bypass
relevance: low
summary: "SuperTokens Core deprecated tenant update APIs could turn a required secondary factor into a first factor, allowing single-factor sign-in"
---

# GHSA-9mv6-rgp8-qc98: Deprecated CDI 5.0 tenant updates can turn a required secondary factor into a first factor, allowing single-factor sign-in

## What happened

Through the deprecated non-v2 tenant create and update endpoints at CDI 5.0 or later, certain call sequences stored firstFactors as null while a recipe was enabled only because it was a required secondary factor. Null means every enabled recipe is a first factor, so for example an SMS OTP meant as a second step could alone complete sign-in.

## Relevance to nauth

nauth has no MFA and no per-tenant factor configuration, so this does not apply. The general lesson about null meaning "allow everything" is worth remembering in src/config.rs defaults (signup mode, public_paths, link methods: an empty methods list in link_matches() means GET/HEAD only, which is the safe direction).

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-9mv6-rgp8-qc98
