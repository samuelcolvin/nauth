---
id: GHSA-vrv3-3j98-vfpp
project: Logto
category: identity
published: 2026-09-01
severity: high
cvss: 7.3
affected: ">= 1.38.0, <= 1.42.0"
fixed: "1.43.0"
class: privilege escalation
relevance: medium
summary: "Logto token exchange accepted an ID token as an access-token subject and ignored its client, widening consented credentials."
---

# GHSA-vrv3-3j98-vfpp: Token exchange accepts an ID token as an access-token subject and ignores the subject token's issuing client, widening a consented credential into the user's full first-party API authorization

## What happened
Logto's token exchange grant did not check what kind of token it received as subject_token. If opaque lookup failed it fell back to JWT verification that checked only the signature and issuer, so an OIDC ID token signed by the same keys was accepted as an access token. It also ignored which client the subject token belonged to, so a narrowly consented credential could be swapped for a broader first-party API token.

## Relevance to nauth
nauth has no token exchange grant and does not accept its own JWTs as credentials; the upstream assertion from src/gateway/identity.rs is stripped from client requests in src/headers.rs. src/gateway/keys.rs only accepts each key kind in its own place, which is the property Logto lacked; keep the client binding in src/gateway/oauth.rs refresh and revocation checks.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-vrv3-3j98-vfpp
