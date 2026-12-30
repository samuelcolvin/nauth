---
id: GHSA-p88q-p28c-j9jf
project: Logto
category: identity
published: 2026-09-01
severity: high
cvss: unknown
affected: "<= 1.42.0"
fixed: "1.43.0"
class: account takeover
relevance: medium
summary: "Logto social/SSO landing flow honored an attacker-controlled native_callback parameter, leaking provider authorization codes for cross-session takeover."
---

# GHSA-p88q-p28c-j9jf: OAuth/SSO authorization-code exfiltration and cross-session account takeover via attacker-controlled native_callback parameter in social/SSO landing flow

## What happened
Logto's social and SSO landing page accepted a `native_callback` parameter and forwarded the provider's code and state to it. Because the state check only compared the value against what the same session had stored, an attacker could start a flow, have the victim complete the provider step, collect the code at their callback and redeem it in their own session, signing in as the victim.

## Relevance to nauth
The nauth equivalent is the provider callback in src/gateway/login.rs: state, nonce and PKCE verifier live in a sealed per-browser cookie and the state is compared in constant time, and the post-login target is restricted by `safe_next()` to local paths. Check that no other parameter can redirect the provider code elsewhere and that the redirect_uri sent to Google/GitHub is always the fixed site callback.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-p88q-p28c-j9jf
