---
id: GHSA-3wf5-rj6w-7527
project: authentik
category: identity
published: 2026-05-12
severity: high
cvss: 7.4
affected: "<= 2025.12.4; <= 2026.2.2"
fixed: 2025.12.5, 2026.2.3
class: redirect URI poisoning
relevance: medium
summary: "An authentik OAuth2 provider with no redirect URIs saved the first, unauthenticated authorize request redirect_uri permanently, enabling code theft."
---

# GHSA-3wf5-rj6w-7527: OAuth2 Redirect URI Poisoning via Auto-Save on Unconfigured Provider

## What happened
If an OAuth2/OIDC provider had no redirect URIs configured, authentik stored whatever redirect_uri arrived in the first authorization request. This ran before authentication, so an anonymous attacker could set the provider redirect URI to their own server and receive every later authorization code.

## Relevance to nauth
nauth DCR (src/gateway/oauth.rs register) requires 1 to 10 redirect URIs, each checked by redirect_uri_ok, and authorize only accepts an exact match against the stored list; nothing writes redirect URIs during authorize. Admin-created clients (src/admin/api.rs create_client) are worth checking for the same invariant: no empty list that later gets filled implicitly. nauth has since removed service clients with their secrets and scopes, and `create_client` with them. A link still exists: it is a token in a URL, which works for `GET` and `HEAD` on the paths in its record.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-3wf5-rj6w-7527
