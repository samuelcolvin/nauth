---
id: GHSA-cgpp-6xcr-2533
project: envoy
category: proxy-webserver
published: 2026-12-16
severity: medium
cvss: 4.2
affected: ">= 1.1.0, <1.41.0"
fixed: none listed in the advisory
class: auth bypass (TLS session resumption)
relevance: low
summary: "TLS session resumption bypasses downstream client-authentication policy changes"
---

# GHSA-cgpp-6xcr-2533: TLS session resumption bypasses downstream client-authentication policy changes

## What happened
The digest Envoy uses to tie TLS sessions to a server context left out settings that decide whether a client is accepted, including require_client_certificate, all but the first CA of a bundle and SPIFFE SAN matchers. When ticket keys survive a config change or are shared between listeners, a client that got a session under a lax policy (no client cert) can resume it after the policy is tightened and still be served. A fresh connection is correctly rejected. The advisory lists no patched release.

## Relevance to nauth
nauth does not do downstream mTLS or terminate client-certificate auth; tls.rs only builds the outbound reqwest client. Not applicable, though any future session-ticket support should bind tickets to the auth policy.

## References
- https://github.com/envoyproxy/envoy/security/advisories/GHSA-cgpp-6xcr-2533
- https://github.com/advisories/GHSA-cgpp-6xcr-2533
