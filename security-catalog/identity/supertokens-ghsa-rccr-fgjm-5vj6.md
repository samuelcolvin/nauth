---
id: GHSA-rccr-fgjm-5vj6
project: SuperTokens
category: identity
published: 2026-11-09
severity: high
cvss: 7.4
affected: ">= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: session fixation
relevance: medium
summary: "SuperTokens Core SAML replay protection could be bypassed by an assertion without NotOnOrAfter once its consumed record was purged"
---

# GHSA-rccr-fgjm-5vj6: SAML replay protection (GHSA-3r7x) bypass: an assertion without Conditions@NotOnOrAfter is accepted again after its consumed record is purged

## What happened

The single-use check added for GHSA-3r7x kept consumed assertion IDs only until a computed expiry. For assertions without a NotOnOrAfter condition that expiry could come before the last moment the callback would still accept the assertion, and nothing signed bounded its age. After the record was purged, the same signed assertion was accepted again and minted a fresh authorization code.

## Relevance to nauth

nauth has no SAML, but the same rule applies to its used-code and used-refresh-token records: they must be kept at least as long as the credential could still be accepted. src/gateway/oauth.rs keeps the used record "until it would have expired" and src/gateway/sweep.rs removes expired ones; confirm sweep deletes on the credential's own expiry, and that token() checks expiry for codes, so no purged record can be replayed.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-rccr-fgjm-5vj6
