---
id: CVE-2026-156145, CVE-2026-153384, CVE-2026-109758, CVE-2026-61834, CVE-2026-67330, CVE-2026-67331, CVE-2026-121454
project: "SCIM provisioning endpoints: Snipe-IT, Octopus Server, Perforce Helix Authentication Service (+ scim-patch), better-auth SCIM plugin, Padloc"
category: cross-product
published: 2026-08-01
severity: critical
cvss: 9.9/9.4 (CVE-2026-67330); 9.3 (CVE-2026-109758); 8.7 (CVE-2026-67331); 8.5 (CVE-2026-156145); 7.5 (CVE-2026-153384); 6.3 (CVE-2026-121454); 4.3 (CVE-2026-61834)
affected: Snipe-IT 6.0.0 to < 8.8.1; Octopus Server 3.0.0 to < 2026.2.13836 and 2026.3.0 to < 2026.3.16281; Perforce HAS 2022.1-2025.2; scim-patch < 0.9.2; @better-auth/scim 1.4.0-beta.27 to < 1.6.22 and 1.5.0 to < 1.7.0-beta.4; Padloc < 4.3.1
fixed: Snipe-IT 8.8.1; Octopus 2026.2.13836, 2026.3.16281; HAS 2026.1; scim-patch 0.9.2; better-auth 1.6.22 / 1.7.0-beta.4+; Padloc 4.3.1
class: SCIM authentication/authorization bypass
relevance: high
summary: "SCIM APIs accepted any bearer token, any user API key, default shipped tokens or deactivated admins; one let a user set externalId to hijack another person's first SSO sign-in"
---

# SCIM provisioning endpoint failures (2026 cluster)

## What happened
Several SCIM servers failed at the boundary between provisioning credentials and ordinary users in 2026. Octopus Server's SCIM API accepted any user's API key, so a user with no permissions could set their own SCIM `externalId` to another person's Entra ID object id and receive that person's first sign-in and groups (CVE-2026-153384). Snipe-IT's SCIM routes skipped the "user is activated" middleware, so a deactivated superadmin's unrevoked token could read users and PATCH `active` back to true, undoing offboarding (CVE-2026-156145). Perforce HAS shipped a default SCIM bearer token copied into live configs (CVE-2026-109758), chainable with prototype pollution in the scim-patch library's PATCH path handling (CVE-2026-61834). better-auth's SCIM plugin let users mint tokens whose provider id collided with existing SSO providers, or manage other users' SCIM providers (CVE-2026-67330/67331). Padloc accepted any non-empty bearer token on SCIM GET (CVE-2026-121454).

## Relevance to nauth
admin.rs authenticates every admin route but `POST {paths.admin}/token` through `admin::caller`, which requires an admin or a client with the scope that the route needs (`admin::Needs`). The token endpoint authenticates the client itself, and refuses one with no scope with a 400. This avoids the "any token" and "any user key" bugs. Tests should confirm that a token of a deleted client is refused, that a token without the scope gets 403 on every verb, and that there is no default or example token in examples/ that could reach production. nauth has no SCIM endpoint, and nothing changes a user's email after the user is created, so an existing user's identity cannot be re-pointed to another person.

## References
- https://github.com/grokability/snipe-it/security/advisories/GHSA-2wmv-fvqq-6ppr
- https://advisories.octopus.com/post/2026/sa2026-35/
- https://portal.perforce.com/s/cve/a91Qi000003GITtIAO/unauthenticated-rce-via-prototype-pollution-in-helix-authentication-service
- https://github.com/thomaspoignant/scim-patch/security/advisories/GHSA-2mhw-wcx5-v3xj
- https://github.com/better-auth/better-auth/security/advisories/GHSA-rjg6-39jm-rgg4
- https://github.com/better-auth/better-auth/security/advisories/GHSA-j8v8-g9cx-5qf4
- https://github.com/padloc/padloc/issues/795
