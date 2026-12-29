---
id: RUSTSEC-2026-0346, GHSA-c8m5-c952-6cm4, CVE-2026-123609
project: rustls
category: nauth-dependency
published: 2026-10-14
severity: medium
cvss: 4
affected: ">=0.21.0, <0.23.46"
fixed: "0.23.46"
class: secret disclosure via Debug/logging
relevance: medium
summary: "rustls 0.21.0 to 0.23.45 derived Debug on client session values, printing master secrets/PSKs; locked 0.23.49 is fixed"
---

# RUSTSEC-2026-0346: Debug impls for client session values expose TLS secrets

## What happened
`Tls12ClientSessionValue` and `Tls13ClientSessionValue` had derived `Debug` implementations that printed the TLS 1.2 master secret or TLS 1.3 resumption PSK. A custom `ClientSessionStore` that logged them with `{:?}` would leak the secrets to log readers. Normal connection and built-in cache output was redacted. Fixed in 0.23.46.

## Relevance to nauth
rustls 0.23.49 is locked and fixed; nauth does not implement a custom ClientSessionStore. (Locked version: 0.23.49.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0346.html
- https://github.com/rustls/rustls/security/advisories/GHSA-c8m5-c952-6cm4
- https://github.com/rustls/rustls/pull/3299
- https://github.com/rustls/rustls/pull/3354
- https://github.com/rustls/rustls/commit/dcdb9464d376f45f42a94a5f837cda1506449f23
- https://github.com/rustls/rustls/commit/f5f7bf5078a7edcbd81a9e82a97f2bd14dc1c855
- https://github.com/rustls/rustls
- https://github.com/advisories/GHSA-c8m5-c952-6cm4
- https://osv.dev/vulnerability/RUSTSEC-2026-0346
