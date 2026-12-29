---
id: GHSA-pw6j-qg29-8w7f
project: tornado
category: python-web
published: 2026-06-15
severity: medium
cvss: 5.9
affected: "<= 6.5.6"
fixed: "6.5.7"
class: credential leak (handle reuse)
relevance: low
summary: "Tornado: CurlAsyncHTTPClient leaks per-request credentials on handle reuse"
---

# GHSA-pw6j-qg29-8w7f: Tornado: CurlAsyncHTTPClient leaks per-request credentials on handle reuse

## What happened
CurlAsyncHTTPClient reused pycurl handles without resetting them, so credentials and other per-request options from one request could leak into later requests.

## Relevance to nauth
HTTP client-side issue in the upstream application's outbound requests; nauth's request path does not touch it.

## References
- https://github.com/advisories/GHSA-pw6j-qg29-8w7f
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-pw6j-qg29-8w7f
