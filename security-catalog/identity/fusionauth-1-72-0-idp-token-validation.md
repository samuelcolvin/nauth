---
id: fusionauth-1-72-0-idp-token-validation
project: fusionauth
category: identity
published: 2026-12-08
severity: unknown
cvss: unknown
affected: "< 1.72.0"
fixed: "1.72.0"
class: auth bypass
relevance: high
summary: "FusionAuth accepted Google id_tokens with a missing or wrong aud and Twitch or Epic tokens issued to other clients at its identity provider login endpoint."
---

# fusionauth-1-72-0-idp-token-validation: Identity provider token validation fixes (Google aud, Twitch and Epic client binding)

## What happened
The /api/identity-provider/login endpoint did not fully check who provider tokens were issued to. A Google id_token with no aud claim, or an aud for a different client, was accepted, as were Twitch and Epic Games access tokens issued to another client id, so a token obtained through any other app using the same provider could sign a user in. 1.72.0 rejects these, requires data.code alongside data.token for Google and Facebook in UseRedirect mode, and prefers data.code when both are sent.

## Relevance to nauth
High: this is the id_token audience check on the sign-in side. I checked src/gateway/login.rs and src/jwt.rs: the Google id_token is validated for its audience (the client_id), exp, iss and sub, with the issuer pinned to both Google spellings, and a nonce compared to the SignInState cookie, and nauth only accepts tokens it obtained itself by exchanging the code. For GitHub (OAuth, no id_token) make sure the user API call uses the access token from nauth's own code exchange and never one supplied by the client.

## References
- https://fusionauth.io/docs/release-notes
