---
id: GHSA-p2fr-6hmx-4528
project: Better Auth OAuth provider
category: mcp-oauth-jwt
published: 2026-07-07
severity: medium
cvss: 6.4
affected: "@better-auth/oauth-provider >= 1.4.8, < 1.7.0-beta.4"
fixed: "@better-auth/oauth-provider 1.7.0-beta.4"
class: token audience / resource binding
relevance: high
summary: "@better-auth/oauth-provider may provide access tokens for unauthorized audiences via unbound resource indicators"
---

# GHSA-p2fr-6hmx-4528: @better-auth/oauth-provider may provide access tokens for unauthorized audiences via unbound resource indicators

## What happened
The Better Auth OAuth provider advisory "@better-auth/oauth-provider may provide access tokens for unauthorized audiences via unbound resource indicators" was published on 2026-07-07. @better-auth/oauth-provider lets an OAuth client choose the access-token audience through the RFC 8707 resource parameter at the token endpoint. It does not bind that choice to the authorization grant. A client that completes a normal authorization flow can request a JWT access token whose audience targets a resource server the authorization never covered. The only constraint is that the resource appears in the server's validAudiences allowlist. Affected: @better-auth/oauth-provider >= 1.4.8, < 1.7.0-beta.4. Fixed: @better-auth/oauth-provider 1.7.0-beta.4.

## Relevance to nauth
nauth stores the RFC 8707 resource with each opaque access token (src/gateway/oauth.rs issue_pair) and checks resource against the site origin with resource_ok at authorize and token time. Check that the bearer check in src/gateway/auth.rs only accepts tokens issued by this site for this resource, and that admin client_credentials tokens and user tokens cannot be used for each other's routes.

## References
- https://github.com/advisories/GHSA-p2fr-6hmx-4528
- https://github.com/better-auth/better-auth/security/advisories/GHSA-p2fr-6hmx-4528
- https://github.com/better-auth/better-auth/releases/tag/v1.7.0-beta.4
