---
id: GHSA-hpc5-3pxp-x6q7
project: SuperTokens
category: identity
published: 2026-10-22
severity: high
cvss: 7.5
affected: ">= 0.12.0, < 0.26.1"
fixed: "0.26.1"
class: DoS
relevance: medium
summary: "supertokens-golang panicked on an access token whose JWT header lacked a string typ, before signature checks, crashing some servers"
---

# GHSA-hpc5-3pxp-x6q7: Access token without a string typ header makes session verification panic

## What happened

supertokens-golang read the access token header's typ field with an unchecked type assertion before verifying the signature. A token with no typ, or a non-string typ, caused a panic in session verification. Under net/http this only killed the request, but on servers that do not recover panics, such as Fiber without its recover middleware, one request could take down the process.

## Relevance to nauth

The Rust analogue is a panic (unwrap, indexing, slicing on char boundaries) while parsing untrusted credentials before authentication. Check Key::parse in src/gateway/keys.rs, bearer() and split_auth_param in src/gateway/auth.rs/src/headers.rs, cookie parsing in src/gateway/login.rs read_cookie and basic() in src/gateway/oauth.rs for any unwrap or byte slicing on attacker input; hyper would contain a panic to one connection task, but it is still worth avoiding.

## References

- https://github.com/supertokens/supertokens-golang/security/advisories/GHSA-hpc5-3pxp-x6q7
