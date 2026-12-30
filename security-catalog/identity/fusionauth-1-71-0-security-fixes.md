---
id: fusionauth-1-71-0-security-fixes
project: fusionauth
category: identity
published: 2026-11-17
severity: unknown
cvss: unknown
affected: "< 1.71.0"
fixed: "1.71.0"
class: auth bypass
relevance: medium
summary: "FusionAuth 1.71.0 fixed device grant client authentication and user_code approval, passwordless and MFA issues, SAML parsing and refresh token tenant isolation."
---

# fusionauth-1-71-0-security-fixes: Device grant, passwordless, MFA, SAML and tenant isolation fixes

## What happened
1.71.0 applies the application client authentication policy to the device authorization grant, and stops a user_code parameter on the authorization code or implicit grant from approving a device. It also fixes unspecified issues in passwordless login and MFA enrollment, hardens SAML request and response parsing, fixes tenant isolation when reading refresh tokens with a tenant-scoped API key, and verifies the signature of the Java runtime that the startup scripts download. Separately it now rejects authorized redirect URLs containing a fragment, at configuration time and on /oauth2/authorize.

## Relevance to nauth
nauth has no device grant, passwordless, MFA, SAML or tenants. The redirect fragment rule is already enforced: src/gateway/oauth.rs `redirect_uri_ok` refuses URLs with a fragment, userinfo, or over 2000 bytes. The client-authentication point does not apply: every app is a public client that uses PKCE, and `oauth::from_app` refuses a request that sends a client secret or assertion.

## References
- https://fusionauth.io/docs/release-notes
