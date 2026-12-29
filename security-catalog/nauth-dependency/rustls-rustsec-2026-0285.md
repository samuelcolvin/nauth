---
id: RUSTSEC-2026-0285, GHSA-2mjx-qc3c-rqvc, CVE-2026-123613
project: rustls
category: nauth-dependency
published: 2026-09-14
severity: medium
cvss: 5.3
affected: ">=0.23.13, <0.23.45"
fixed: "0.23.45"
class: TLS state machine / protocol violation
relevance: medium
summary: "rustls 0.23.13 to 0.23.44 accepted handshake messages that spanned a key change; locked 0.23.49 is fixed"
---

# RUSTSEC-2026-0285: TLS 1.3 handshake messages accepted across encryption-level boundaries

## What happened
rustls accepted a TLS 1.3 handshake message at the wrong encryption level when it followed a key-changing message in the same record, for example a plaintext EncryptedExtensions packed after ServerHello. RFC 8446 requires rejecting this. The transcript is still authenticated, so the advisory says an attacker cannot alter or complete a handshake; the effect is accepting messages in plaintext that should be encrypted. Fixed in 0.23.45.

## Relevance to nauth
rustls 0.23.49 is locked (reqwest, hyper-rustls, tokio-rustls, logfire) and is fixed. (Locked version: 0.23.49.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0285.html
- https://github.com/rustls/rustls/security/advisories/GHSA-2mjx-qc3c-rqvc
- https://github.com/rustls/rustls/pull/3265
- https://github.com/golang/go/commit/5046bdf8a612b35a2c1a9e168054c1d5c65e7dd7
- https://github.com/rustls/rustls/commit/98456aea708a7e3c6151e00ca2d4428e7a58257a
- https://github.com/rustls/rustls
- https://github.com/rustls/rustls/releases/tag/v/0.23.45
- https://github.com/advisories/GHSA-2mjx-qc3c-rqvc
- https://osv.dev/vulnerability/RUSTSEC-2026-0285
