---
id: GHSA-6c2f-rc7q-c43c
project: mod_auth_openidc
category: proxy-webserver
published: 2026-11-23
severity: high
cvss: 7.4
affected: ">= 2.3.0, <= 2.4.20.4"
fixed: "2.4.20.5"
class: header injection / identity spoofing
relevance: high
summary: "mod_auth_openidc: Request headers named by OIDCAuthNHeader, OIDCWhiteListedClaims or OIDCPassUserInfoAs are scrubbed only in their exact spelling"
---

# GHSA-6c2f-rc7q-c43c: Request headers named by OIDCAuthNHeader, OIDCWhiteListedClaims or OIDCPassUserInfoAs are scrubbed only in their exact spelling

## What happened
The module removes client-sent copies of the identity headers it sets, but for explicitly configured names it matched only the exact spelling. A client sending the name in other case (HTTP/2 always lowercases) or with `_` instead of `-` got its value through to the application, and OIDCPassUserInfoAs header names were not scrubbed at all. With OIDCUnAuthAction pass, an anonymous `x-remote-user: admin` was taken as user admin.

## Relevance to nauth
This is nauth's design exactly. http::HeaderMap lowercases names, so case variants of nauth-jwt-assertion are removed by to_upstream in src/headers.rs, and underscore spellings (nauth_jwt_assertion, x_forwarded_for, x_real_ip) are removed too, because to_upstream drops every header whose name has an underscore. The JWT is signed so a forged value should fail verification, and forwarded-header spoofing by underscore spellings is closed: to_upstream drops every header whose name has an underscore (see security-catalog/cross-product/underscore-and-forwarded-header-spoofing.md).

## References
- https://github.com/OpenIDC/mod_auth_openidc/security/advisories/GHSA-6c2f-rc7q-c43c
