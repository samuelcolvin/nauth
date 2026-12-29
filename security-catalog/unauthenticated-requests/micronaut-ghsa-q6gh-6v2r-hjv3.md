---
id: GHSA-q6gh-6v2r-hjv3
project: Micronaut
category: unauthenticated-requests
published: 2026-07-09
severity: medium
cvss: 6.8 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:N/A:N
affected: io.micronaut:micronaut-http-client >= 1.2.8, < 3.10.6; io.micronaut:micronaut-http-client >= 4.0.0-M1, < 4.10.24; io.micronaut:micronaut-http-client >= 5.0.0-M1, < 5.0.1
fixed: 3.10.6, 4.10.24, 5.0.1
class: challenge followed by client
relevance: medium
summary: "Micronaut's HTTP client follows redirects across domains with Authorization, Cookie and Proxy-Authorization attached."
---

# GHSA-q6gh-6v2r-hjv3: DefaultHttpClient forwards Authorization and Cookie to redirect targets on other domains

## What happened
DefaultHttpClient follows redirects and forwards Authorization, Cookie and Proxy-Authorization to targets on other domains. Its blocklist filters only a few framing headers. There is also no maximum redirect count.

Mechanism: A cross-domain redirect followed with the Authorization, Cookie and Proxy-Authorization headers.

## Relevance to nauth
This class is about clients. nauth's own challenge is `Bearer resource_metadata=` followed by a URL built from `site.url`, so it cannot point a client at another server. As a client, nauth sends requests only to the provider URLs in its configuration and to the store, with `outbound::Http`, and acts on no `WWW-Authenticate` header. An MCP client that follows nauth's challenge must still check that the metadata names the resource it called. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23.

## References
- https://github.com/advisories/GHSA-q6gh-6v2r-hjv3
- https://github.com/micronaut-projects/micronaut-core/security/advisories/GHSA-q6gh-6v2r-hjv3
- https://github.com/micronaut-projects/micronaut-core/commit/64e539736b8168f201d868b02ace50fe14f57418
- https://github.com/micronaut-projects/micronaut-core/commit/70cab4b44fbf985faba2846091f2356b5bd70719
- https://github.com/micronaut-projects/micronaut-core/commit/9770328999f490bdfbb9e25addd45bf73d4a173a
