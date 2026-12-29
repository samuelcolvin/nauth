---
id: GHSA-qwgh-2vcv-g2f7
project: block-buffer
category: nauth-dependency
published: 2026-08-19
severity: medium
cvss: unknown
affected: ">=0.11.0, <0.12.1"
fixed: "0.12.1"
class: unsoundness (out-of-bounds after panic)
relevance: low
summary: "block-buffer 0.11.0 to 0.12.0 could corrupt its cursor if a compress callback panicked; locked 0.10.4 and 0.12.3 are not affected"
---

# GHSA-qwgh-2vcv-g2f7: Panic corrupts inline buffer position

## What happened
If the compression callback panicked inside `EagerBuffer` or `ReadBuffer` and the panic was caught, the stored cursor could be left invalid, allowing out-of-bounds reads and writes on later use. Fixed in 0.12.1.

## Relevance to nauth
block-buffer 0.10.4 and 0.12.3 are locked (digest/md-5 chains); neither is in the affected range. (Locked versions: 0.10.4, 0.12.3.)

## References
- https://github.com/RustCrypto/utils/security/advisories/GHSA-qwgh-2vcv-g2f7
- https://github.com/RustCrypto/utils
- https://github.com/RustCrypto/utils/releases/tag/block-buffer-v0.12.1
- https://github.com/advisories/GHSA-qwgh-2vcv-g2f7
- https://osv.dev/vulnerability/GHSA-qwgh-2vcv-g2f7
