---
id: GHSA-m734-pwcf-jp9x
project: SuperTokens
category: identity
published: 2026-11-09
severity: high
cvss: 8.4
affected: ">= 9.3.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: privilege escalation
relevance: low
summary: "SuperTokens Core OAuth login and consent accept/reject endpoints did not check the challenge belonged to the calling app, allowing cross-app impersonation"
---

# GHSA-m734-pwcf-jp9x: OAuth2 login and consent accept/reject endpoints did not check that the request belongs to the calling app's OAuth client, allowing cross-app impersonation and denial of service

## What happened

On a multi-app SuperTokens Core sharing one Hydra instance, the four endpoints that accept or reject OAuth login and consent challenges forwarded them to Hydra without verifying the challenge's client belonged to the calling app. A holder of one app's API key could accept another app's login challenge for any subject, impersonating users there, or reject challenges to deny service.

## Relevance to nauth

nauth implements its own authorize and consent flow in src/gateway/oauth.rs; decide() should bind the consent decision to the signed-in user's session and the specific pending request (client, redirect_uri, PKCE challenge, resource) and require same_origin(). It has no multi-app split, so the cross-app aspect does not apply.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-m734-pwcf-jp9x
