---
id: GHSA-47vj-9r25-wv5j
project: envoy
category: proxy-webserver
published: 2026-10-06
severity: medium
cvss: 6.5
affected: ">= 1.33.0"
fixed: 1.36.12 1.37.8 1.38.6 1.39.3
class: DoS (null dereference)
relevance: medium
summary: "Crash in api_key_auth HTTP filter when hiding credentials on requests without a :path header (CONNECT)"
---

# GHSA-47vj-9r25-wv5j: api_key_auth filter crash when hiding credentials on path-less CONNECT requests

## What happened
With api_key_auth configured to hide credentials and a query key source next to another source, the filter strips the key from every source, including the query one, and reads :path without checking it exists. A client holding any valid API key can send a classic CONNECT request (which has no :path) and crash the whole Envoy process, repeatedly.

## Relevance to nauth
nauth also strips a credential from the query string (headers::split_auth_param, used from auth.rs) before forwarding, so the class (credential-hiding code assuming a request shape) is adjacent. CONNECT is refused with a 405 in server::route before the path is checked, and Rust has no null deref; the test `connect_refused_over_http2` and the raw requests in tests/proxy.rs cover it.

## References
- https://github.com/envoyproxy/envoy/security/advisories/GHSA-47vj-9r25-wv5j
- https://github.com/advisories/GHSA-47vj-9r25-wv5j
