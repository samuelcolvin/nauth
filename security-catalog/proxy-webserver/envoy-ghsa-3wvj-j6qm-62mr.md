---
id: GHSA-3wvj-j6qm-62mr
project: envoy
category: proxy-webserver
published: 2026-10-23
severity: critical
cvss: 9.2 (CVSS v4)
affected: ">= 1.18.0, <1.40.0"
fixed: 1.36.12 1.37.8 1.38.6 1.39.3
class: memory corruption (decompressor)
relevance: low
summary: "Out-of-Bounds Write in Brotli Decompressor"
---

# GHSA-3wvj-j6qm-62mr: Out-of-bounds write in the Brotli decompressor

## What happened
Envoy builds that bundled a vulnerable Brotli library could write past the decoder state buffer while decompressing a crafted Brotli stream. A remote, unauthenticated client (or upstream, depending on direction) could corrupt memory, leak memory contents, crash the proxy or possibly run code. Only deployments with the Brotli decompressor configured are affected. The underlying Brotli bug is tracked as CVE-2026-111497 according to the advisory.

## Relevance to nauth
nauth does not decompress request or response bodies; bodies stream through proxy.rs untouched and there is no brotli/zstd/gzip dependency in src/. Nothing to check.

## References
- https://github.com/envoyproxy/envoy/security/advisories/GHSA-3wvj-j6qm-62mr
- https://github.com/advisories/GHSA-3wvj-j6qm-62mr
- https://www.cve.org/CVERecord?id=CVE-2026-111497
