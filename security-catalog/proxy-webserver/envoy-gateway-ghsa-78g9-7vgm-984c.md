---
id: GHSA-78g9-7vgm-984c
project: Envoy Gateway
category: proxy-webserver
published: 2026-09-03
severity: medium
cvss: 4.3
affected: "< 1.8.4, < 1.9.1"
fixed: 1.8.4, 1.9.1
class: SSRF (OIDC discovery)
relevance: medium
summary: "The controller fetched <issuer>/.well-known/openid-configuration for any tenant-supplied OIDC issuer and reported the status code, giving a blind SSRF oracle"
---

# GHSA-78g9-7vgm-984c: OIDC issuer URL fetched without host allowlist enables blind SSRF with status-code oracle from controller

## What happened
A tenant who could create a SecurityPolicy with an OIDC provider could set the issuer to an internal URL. The controller then fetched the OpenID discovery document from inside the cluster and reported the HTTP status in the SecurityPolicy status, a blind GET SSRF with a status-code oracle usable to probe internal services and cloud metadata.

## Relevance to nauth
nauth does not do OIDC discovery; Google and GitHub endpoint URLs are fixed in operator config (src/config.rs Provider), and the outbound client in src/tls.rs does not follow redirects. Untrusted users cannot choose what nauth fetches.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-78g9-7vgm-984c
