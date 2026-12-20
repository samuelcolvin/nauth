---
id: GHSA-cf8x-9m69-3gg3
project: Bun
category: js-web
published: 2026-10-24
severity: high
cvss: unknown
affected: bun >= 1.3.14, < 1.4.4
fixed: bun 1.4.4
class: DoS
relevance: medium
summary: "HTTP/3 QPACK amplification allows remote memory exhaustion and CPU stall"
---

# GHSA-cf8x-9m69-3gg3: HTTP/3 QPACK amplification allows remote memory exhaustion and CPU stall

## What happened
A remote, unauthenticated peer can exhaust memory or stall a Bun process that uses HTTP/3. A small request can decode to a very large set of headers, and Bun 1.4.3 and earlier do not limit the decoded size. This is the "Header Accordions" QPACK amplification attack that FoxIO published on October 20, 2026. The write-up lists Bun as affected.

## Relevance to nauth
This is a bug in the Bun runtime itself; nauth is a separate Rust binary and is not affected. It matters only when the upstream runs on Bun, where nauth forwards requests to it but does not filter bodies or most headers.

## References
- https://github.com/oven-sh/bun/security/advisories/GHSA-cf8x-9m69-3gg3
- https://github.com/advisories/GHSA-cf8x-9m69-3gg3
