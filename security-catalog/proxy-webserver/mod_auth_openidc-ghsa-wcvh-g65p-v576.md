---
id: GHSA-wcvh-g65p-v576
project: mod_auth_openidc
category: proxy-webserver
published: 2026-07-28
severity: low
cvss: unknown
affected: "<= 2.4.19.4"
fixed: "2.4.20"
class: JWT validation (missing audience/issuer check)
relevance: high
summary: "mod_auth_openidc: OAuth 2.0 RS: local JWT Access Token skips audience validation when using 'Require valid-user'"
---

# GHSA-wcvh-g65p-v576: OAuth 2.0 RS: local JWT access token skips audience validation with "Require valid-user"

## What happened
In the deprecated OAuth 2.0 Resource Server mode with local JWT validation, the module checked the token signature but had no way to require an expected `aud` or `iss`, and did not require `exp`. With only `Require valid-user`, any token signed by the configured key set was accepted, including one minted for another resource server that shares the authorization server's keys. The maintainer treats it as hardening; 2.4.20 adds expected issuer/audience directives. No CVE or CVSS was assigned.

## Relevance to nauth
The class sits directly in nauth: the Google ID token check in google() in src/gateway/login.rs sets audience to the client id, accepts both Google issuer spellings and requires exp/iss/aud/sub, which is right. nauth's own access tokens are opaque store records bound to a resource that must be this site (resource_ok in src/gateway/oauth.rs), and the Nauth-Jwt-Assertion it signs (src/gateway/identity.rs) sets aud and iss to the site origin, so upstreams should be told to check aud as well as the signature.

## References
- https://github.com/OpenIDC/mod_auth_openidc/security/advisories/GHSA-wcvh-g65p-v576
