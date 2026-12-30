---
id: GHSA-vp65-6644-qpqj
project: Envoy Gateway
category: proxy-webserver
published: 2026-09-03
severity: medium
cvss: 5.3
affected: "< 1.8.4, < 1.9.1"
fixed: 1.8.4, 1.9.1
class: credential exposure (plaintext fallback)
relevance: medium
summary: "The Wasm OCI fetcher retried failed HTTPS requests over plaintext HTTP with the same registry credentials"
---

# GHSA-vp65-6644-qpqj: OCI image fetcher sends registry credentials over cleartext HTTP on insecure retry, exposing credentials to on-path attacker

## What happened
When fetching OCI artifacts for Wasm extensions, the image fetcher silently retried a failed HTTPS request over plain HTTP, reusing the same authentication options. An on-path attacker who blocked the HTTPS attempt could capture the registry username and password from the fallback request.

## Relevance to nauth
nauth sends client secrets and authorization codes to Google and GitHub token endpoints (src/gateway/login.rs) with the reqwest client in src/tls.rs. URLs are configured as https and redirects are disabled (Policy::none), so there is no silent downgrade; config validation could also refuse http:// provider URLs outside tests.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-vp65-6644-qpqj
