---
id: GHSA-pcqq-8h5m-8gmc
project: h3 (Nuxt server)
category: js-web
published: 2026-12-10
severity: medium
cvss: 5.3 (CVSS v3)
affected: h3 >= v2.0.1-rc.5
fixed: h3 >= v2.0.1-rc.18
class: IP / header spoofing
relevance: high
summary: "bodyLimit bypass via spoofed Content-Length header allows memory exhaustion DoS"
---

# GHSA-pcqq-8h5m-8gmc: bodyLimit bypass via spoofed Content-Length header allows memory exhaustion DoS

## What happened
The bodyLimit middleware and assertBodySize utility trust the Content-Length request header to determine body size. When Content-Length is present and within the limit, the check passes immediately without reading the actual body. An attacker can send a request with a small Content-Length value but an arbitrarily large body, bypassing the size limit. The stream-based byte-counting check (which actually measures the body) only runs when Content-Length is absent.

## Relevance to nauth
nauth strips every `X-Forwarded-*`, `Forwarded` and `X-Real-IP` header from clients and sets its own (src/headers.rs `to_upstream`), so this spoofing is blocked behind nauth as long as the app trusts exactly one proxy hop (nauth on loopback).

## References
- https://github.com/h3js/h3/security/advisories/GHSA-pcqq-8h5m-8gmc
- https://github.com/advisories/GHSA-pcqq-8h5m-8gmc
