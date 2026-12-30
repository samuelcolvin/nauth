---
id: teleport-18-10-3-oidc-idp-jwt-minting
project: teleport
category: identity
published: 2026-08-19
severity: high
cvss: unknown
affected: 18.6.5 - 18.10.2
fixed: "18.10.3"
class: privilege escalation
relevance: medium
summary: "Teleport GenerateAppToken let app service nodes mint OIDC IdP JWTs with any subject, audience, roles and traits, accepted by relying parties."
---

# teleport-18-10-3-oidc-idp-jwt-minting: Arbitrary OIDC IdP JWT minting via app service nodes

## What happened
Teleport can act as an OIDC issuer. The GenerateAppToken API did not properly authorize issuance, so an app service node identity, or a role with create permission on JWT resources, could get tokens signed by the cluster OIDC IdP CA with arbitrary subject, audience, roles and traits. Anyone with filesystem access to an app service node could mint tokens that relying parties trusting the cluster would accept. Affects 18.6.5 and later; fixed in 18.10.3 and announced in 18.10.7.

## Relevance to nauth
nauth signs a 60-second identity JWT for the upstream in src/gateway/identity.rs. Check that the claims always come from the authenticated identity produced in src/gateway/auth.rs and never from request data, that only the signing path in identity.rs can reach the private key from src/gateway/keys.rs, and that the aud is fixed to the site so a token for this upstream cannot be replayed to another relying party.

## References
- https://goteleport.com/docs/changelog/
