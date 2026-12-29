---
id: GHSA-chx6-46f5-w4vp
project: tornado
category: python-web
published: 2026-09-30
severity: high
cvss: 7.5
affected: "<= 6.5.8"
fixed: "6.5.9"
class: DoS (decompression bomb, client)
relevance: low
summary: "tornado: CurlAsyncHTTPClient enforces no response-size limit — decompression bomb drives unbounded memory accumulation to OOM"
---

# GHSA-chx6-46f5-w4vp: tornado: CurlAsyncHTTPClient enforces no response-size limit — decompression bomb drives unbounded memory accumulation to OOM

## What happened
CurlAsyncHTTPClient had no limit on decompressed response size, so a malicious server could make a gzip bomb exhaust client memory.

## Relevance to nauth
HTTP client-side issue in the upstream application's outbound requests; nauth's request path does not touch it.

## References
- https://github.com/advisories/GHSA-chx6-46f5-w4vp
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-chx6-46f5-w4vp
- https://github.com/tornadoweb/tornado/pull/3719
- https://github.com/tornadoweb/tornado/commit/15f056080d8e456f92cca8ad0c33e5a5480414ac
- https://github.com/tornadoweb/tornado/commit/6564e0a0922c16f239d3a18adccd04736e380c89
- https://github.com/tornadoweb/tornado/commit/aa2eb0d989716ac00fe8d7a9919b81c1eccd6ec4
- https://github.com/tornadoweb/tornado/commit/e412435febba4569c552c5c9054f1bf92bd171a9
- https://github.com/tornadoweb/tornado/releases/tag/v6.5.9
