---
id: teleport-18-10-1-join-request-proxy-crash
project: teleport
category: identity
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.1"
class: DoS
relevance: low
summary: "A crafted unauthenticated IAM or Azure join request with missing data made the Teleport proxy dereference nil and crash."
---

# teleport-18-10-1-join-request-proxy-crash: Proxy crash via malformed IAM/Azure join request

## What happened
The Teleport proxy handles node join requests for the IAM and Azure join methods before any authentication. When the request omitted the expected IAM or Azure data, the proxy dereferenced the missing field and the process crashed, so any network client could take the proxy down. Fixed in private release 18.10.1, announced in 18.10.7.

## Relevance to nauth
nauth is Rust, so a missing field is an Option or a deserialization error rather than a nil dereference, but a panic in a pre-auth handler is the equivalent. Check that pre-auth handlers in src/gateway/oauth.rs (register, token, revoke) and src/gateway/login.rs callbacks never unwrap() or index into client-supplied data.

## References
- https://goteleport.com/docs/changelog/
