---
id: draft-ietf-oauth-security-topics-update-03
project: "IETF OAuth WG: Updates to OAuth 2.0 Security BCP (RFC 9700)"
category: cross-product
published: 2026-07-06
severity: unknown
cvss: unknown
affected: OAuth 2.0 clients, authorization servers, brokers and OAuth-as-a-service toolkits
fixed: n/a (specification guidance)
class: OAuth protocol attacks (audience injection, COAT, CORF, session fixation, shared consent)
relevance: high
summary: "Draft BCP update adds audience injection, cross-toolkit account takeover (COAT/CORF), cross-user session fixation that PKCE does not stop, and shared consent in brokered OAuth"
---

# OAuth Security BCP update: COAT, CORF, audience injection, session fixation and shared consent

## What happened
draft-ietf-oauth-security-topics-update-03 (dated 2026-07-06) updates RFC 9700 with five attack classes. Audience injection: a malicious authorization server gets a client assertion and replays it at an honest one; use the issuer identifier as the sole audience. Cross-toolkit OAuth Account Takeover (COAT) generalizes mix-up: bind each configured authorization server to a unique connection-context identifier in the redirect URI and session. Cross-toolkit OAuth Request Forgery (CORF) is the variant where context lives only in the redirect URI. Cross-user OAuth session fixation: an attacker starts a flow and the victim finishes it; PKCE does not prevent it, so the client must check the same user started and completed the flow. Shared consent in brokered OAuth: a broker reusing one upstream registration must show its own per-client consent and never reuse consent across downstream clients.

## Relevance to nauth
nauth is both an OAuth client (Google/GitHub sign-in, login.rs) and a broker-like authorization server for MCP clients (oauth.rs) that sits on top of an upstream Google/GitHub sign-in, which is exactly the "brokered OAuth" shape of section 2.4: confirm the consent page (consent.html) is shown per client_id and that a user's earlier consent for one DCR client is never reused for another. For sign-in, check the `__Host-nauth-signin` state binds the flow to the browser that started it (session fixation) and that Google and GitHub callbacks are distinguished (COAT/mix-up; login.rs uses separate methods). nauth already returns `iss` (RFC 9207) on authorization responses; if nauth ever accepts private_key_jwt client assertions, require `aud` = issuer.

## References
- https://datatracker.ietf.org/doc/draft-ietf-oauth-security-topics-update/
- https://datatracker.ietf.org/meeting/126/materials/slides-126-oauth-sessa-updates-to-oauth-20-security-best-current-practice-00
