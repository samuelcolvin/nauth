---
id: GHSA-c957-gghr-v6fv
project: Envoy Gateway
category: proxy-webserver
published: 2026-12-16
severity: medium
cvss: 6.1
affected: ">= 1.4.0, < 1.9.5; >= 1.10.0, < 1.10.1"
fixed: 1.9.5, 1.10.1
class: auth bypass (fail-open check)
relevance: medium
summary: "The xDS TokenReview pod-name binding check ran only when Status.User.Extra was non-nil, so unbound service account tokens skipped it entirely"
---

# GHSA-c957-gghr-v6fv: TokenReview fail-open when Status.User.Extra is nil

## What happened
In GatewayNamespaceMode, tokenreview.go wrapped the only authorization check, that the token's pod name matches the node ID, in a test for a non-nil Extra map. An unbound service account token, which any namespace tenant can mint for the envoy-gateway audience, has no Extra and fell through to success, letting the caller request another gateway's configuration.

## Relevance to nauth
Same shape as an auth check that passes when an optional claim is missing. In nauth, check that verification in src/gateway/login.rs (Google ID token claims), src/gateway/oauth.rs (token and client checks) and src/gateway/auth.rs treats a missing claim or field as failure, never as "nothing to check".

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-c957-gghr-v6fv
