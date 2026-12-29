---
id: GHSA-vh4v-2xq2-g5cg
project: oras-go
category: unauthenticated-requests
published: 2026-07-01
severity: medium
cvss: 6.9 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N
affected: oras.land/oras-go/v2 < 2.6.1
fixed: "2.6.1"
class: challenge followed by client
relevance: medium
summary: "oras-go keeps the Authorization header when a registry redirects a request or names an upload Location on another host or port."
---

# GHSA-vh4v-2xq2-g5cg: Registry credentials are forwarded to another origin on a redirect or upload Location

## What happened
A request authenticated to one registry can be redirected to another host or port and still carry the first registry's Authorization header. The same happens for the PUT that follows a blob upload POST when the Location points elsewhere. A registry can use either to collect credentials meant for a different origin.

Mechanism: A 3xx redirect or an upload Location header naming a different host or port, followed with the original Authorization header.

## Relevance to nauth
This class is about clients. nauth's own challenge is `Bearer resource_metadata=` followed by a URL built from `site.url`, so it cannot point a client at another server. As a client, nauth sends requests only to the provider URLs in its configuration and to the store, with `outbound::Http`, and acts on no `WWW-Authenticate` header. An MCP client that follows nauth's challenge must still check that the metadata names the resource it called. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23.

## References
- https://github.com/advisories/GHSA-vh4v-2xq2-g5cg
- https://github.com/oras-project/oras-go/security/advisories/GHSA-vh4v-2xq2-g5cg
- https://github.com/oras-project/oras-go/commit/3c2e884e12ea52b6bff60c97f1edb7df7d0e0909
- https://github.com/oras-project/oras-go/releases/tag/v2.6.1
