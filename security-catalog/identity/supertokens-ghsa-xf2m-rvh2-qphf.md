---
id: GHSA-xf2m-rvh2-qphf
project: SuperTokens
category: identity
published: 2026-11-09
severity: medium
cvss: 4.8
affected: ">= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: auth bypass
relevance: medium
summary: "SuperTokens Core legacy SAML token endpoint ignored the authorization code, so a leaked code alone fetched the user's claims without the client secret"
---

# GHSA-xf2m-rvh2-qphf: Legacy SAML token endpoint did not check the authorization code, so a leaked code could be redeemed for the user's SAML claims without the client secret

## What happened

In SuperTokens Core's legacy SAML OAuth-style flow, the token endpoint verified the client secret but returned the code joined with the client id as the access token without checking the code, and userinfo accepted any bearer of that shape. The client secret therefore protected nothing: anyone who got a user's code from a URL, log or Referer could read that user's claims, and doing so broke the real login since codes are single use.

## Relevance to nauth

nauth's token endpoint in src/gateway/oauth.rs token() loads the code record, verifies its HMAC, and checks client, redirect_uri, expiry and PKCE S256, and access tokens are random credentials, not derived from the code. One related detail: use_once() consumes the code before the client/PKCE match is checked, so anyone who sees a code can burn it (and trigger revoke_family on the legitimate redemption), a denial of service rather than a takeover.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-xf2m-rvh2-qphf
