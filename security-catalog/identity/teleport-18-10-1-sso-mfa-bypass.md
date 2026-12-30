---
id: teleport-18-10-1-sso-mfa-bypass
project: teleport
category: identity
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.1"
class: auth bypass
relevance: medium
summary: "Teleport Auth accepted an empty SSO MFA token before the SSO callback had stored the expected token, letting an attacker skip SSO MFA."
---

# teleport-18-10-1-sso-mfa-bypass: SSO MFA bypass with an empty token

## What happened
Teleport lets an SSO identity provider act as the second factor. The Auth service compared the token the client presented with the token stored when the SSO callback completed, but before the callback had run the stored value was empty, so presenting an empty token matched. An attacker could complete affected MFA flows without ever doing the SSO step. The fix shipped in the private release 18.10.1 and was announced publicly with 18.10.7.

## Relevance to nauth
nauth has no MFA, but the bug class (comparing a presented secret against a not-yet-populated expected value, so empty equals empty) applies to every pending-state check. src/gateway/login.rs compares the returned state and the id_token nonce against the SignInState cookie with crate::crypto::eq; check that a missing or empty state/nonce on either side is refused before the comparison, and that crate::crypto::eq in src/crypto.rs never treats two empty strings as a valid credential (also for link and token secrets in src/gateway/keys.rs).

## References
- https://goteleport.com/docs/changelog/
