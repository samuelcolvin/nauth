---
id: fusionauth-1-69-0-security-fixes
project: fusionauth
category: identity
published: 2026-08-18
severity: unknown
cvss: unknown
affected: "< 1.69.0"
fixed: "1.69.0"
class: multiple
relevance: low
summary: "FusionAuth 1.69.0 restricted which keys verify JWTs and SAML, and fixed a theme sandbox escape, a WebAuthn RP check, DoS bugs and info leaks."
---

# fusionauth-1-69-0-security-fixes: Key restriction, template sandbox escape, WebAuthn relying party and DoS fixes

## What happened
1.69.0 tightened which keys may verify JWTs and SAML payloads (a breaking change for some key rotation setups). It also fixed a theme_manager escaping the template sandbox to run code on the host, the WebAuthn verification not checking the relying party, several denial of service bugs including ones in Prime MVC and java-http, incomplete sanitizing in Admin UI search, and less privileged roles seeing recent login data. The authorization code reuse fix from the same release has its own file.

## Relevance to nauth
The key restriction point maps to src/gateway/identity.rs and src/gateway/keys.rs: tokens nauth signs should be verified only with keys listed in /.well-known/jwks.json for that purpose, and a retired key leaves the JWKS once its `retire_after` time has passed. nauth has no WebAuthn or roles. For DoS, check body limits on pre-auth endpoints in src/gateway/oauth.rs register and token.

## References
- https://fusionauth.io/docs/release-notes
