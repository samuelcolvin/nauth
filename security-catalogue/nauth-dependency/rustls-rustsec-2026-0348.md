---
id: RUSTSEC-2026-0348, GHSA-h2v8-394m-p7vv, CVE-2026-123610
project: rustls
category: nauth-dependency
published: 2026-10-14
severity: low
cvss: 3.7
affected: ">=0.23.9, <0.23.46"
fixed: "0.23.46"
class: memory exhaustion (TLS)
relevance: medium
summary: "rustls with the non-default brotli feature (0.23.9 to 0.23.45) let a 5-byte header trigger a 1 GiB allocation; locked 0.23.49 is fixed"
---

# RUSTSEC-2026-0348: Brotli certificate decompression can allocate up to 1 GiB before authentication

## What happened
The built-in Brotli certificate decompressor, behind the non-default `brotli` feature, honoured a peer-chosen large history window, so a few bytes could make the process allocate 1 GiB before any authentication. Clients talking to a malicious server, and servers requesting client certificates, were exposed. Fixed in 0.23.46.

## Relevance to nauth
rustls 0.23.49 is locked and fixed, and nauth's dependency tree does not enable the brotli feature. (Locked version: 0.23.49.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0348.html
- https://github.com/rustls/rustls/security/advisories/GHSA-h2v8-394m-p7vv
- https://github.com/rustls/rustls/pull/3297
- https://github.com/rustls/rustls/pull/3354
- https://github.com/rustls/rustls/commit/1aa987af37d0d79b98781d345895ac0059ce345c
- https://github.com/rustls/rustls/commit/402b7b78b7ae87d59e19cf07ee07f3fc19e6537e
- https://github.com/rustls/rustls
- https://github.com/advisories/GHSA-h2v8-394m-p7vv
- https://osv.dev/vulnerability/RUSTSEC-2026-0348
