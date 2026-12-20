---
id: GHSA-p268-p2w7-qr8x
project: Bun
category: js-web
published: 2026-11-19
severity: high
cvss: 8.1 (CVSS v3)
affected: bun >= 1.3.14, < 1.4.5
fixed: bun 1.4.5
class: RCE / code injection
relevance: medium
summary: "Bundled LSQUIC has a use-after-free in HTTP/3 header decoding"
---

# GHSA-p268-p2w7-qr8x: Bundled LSQUIC has a use-after-free in HTTP/3 header decoding

## What happened
A remote client with no credentials can trigger a use-after-free in a Bun server that has HTTP/3 turned on. The bug is in LSQUIC, the HTTP/3 library that Bun bundles. An LSQUIC maintainer showed that it can lead to remote code execution in another server that uses LSQUIC. HTTP/3 is experimental and off by default.

## Relevance to nauth
This is a bug in the Bun runtime itself; nauth is a separate Rust binary and is not affected. It matters only when the upstream runs on Bun, where nauth forwards requests to it but does not filter bodies or most headers.

## References
- https://github.com/oven-sh/bun/security/advisories/GHSA-p268-p2w7-qr8x
- https://github.com/advisories/GHSA-p268-p2w7-qr8x
