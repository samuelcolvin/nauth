---
id: RUSTSEC-2026-0347, GHSA-vp88-798v-h67f, CVE-2026-123612
project: rustls
category: nauth-dependency
published: 2026-10-14
severity: low
cvss: 2.3
affected: ">=0.23.44, <0.23.46"
fixed: "0.23.46"
class: TLS ECH data leak
relevance: medium
summary: "rustls 0.23.44-0.23.45 sent early buffered plaintext to the ECH public_name server after rejection; locked 0.23.49 is fixed"
---

# RUSTSEC-2026-0347: Buffered application data sent to outer server after ECH rejection

## What happened
When a server rejected Encrypted Client Hello, rustls finished the handshake with the outer (public_name) server and, while sending the `ech_required` alert, also flushed application data that had been buffered for the inner server. Data meant for the hidden origin went to the authenticated client-facing server. Affected 0.23.44 and 0.23.45; fixed in 0.23.46.

## Relevance to nauth
rustls 0.23.49 is locked and fixed; nauth does not enable ECH. (Locked version: 0.23.49.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0347.html
- https://github.com/rustls/rustls/security/advisories/GHSA-vp88-798v-h67f
- https://github.com/rustls/rustls/pull/3300
- https://github.com/rustls/rustls/pull/3354
- https://github.com/rustls/rustls/commit/2bd5c0cefabb2c5fd4100383a736d59f9671b9b4
- https://github.com/rustls/rustls/commit/4de14a508fbfa2273203ec17d9dfdd0fbd29e8d1
- https://github.com/rustls/rustls/commit/7dcbe4c1ae12185237d22e9197583329630a2014
- https://github.com/advisories/GHSA-vp88-798v-h67f
- https://osv.dev/vulnerability/RUSTSEC-2026-0347
