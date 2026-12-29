---
id: RUSTSEC-2026-0384, GHSA-5wjr-9356-4wc8, CVE-2026-115567
project: tokio
category: nauth-dependency
published: 2026-10-21
severity: medium
cvss: unknown
affected: ">=1.54.0, <1.54.1"
fixed: "1.54.1"
class: data race / use-after-free
relevance: low
summary: "tokio 1.54.0 had a race in Interval that could corrupt memory; locked 1.54.2 is fixed"
---

# RUSTSEC-2026-0384: Race condition in tokio::time::Interval on Tokio 1.54.0

## What happened
On the multi-threaded runtime in 1.54.0, `Interval::poll_tick` could drop a timer entry while the time driver was firing it, a data race and use-after-free in safe code leading to panics or heap corruption. `Sleep` and `Timeout` were not affected. Fixed in 1.54.1.

## Relevance to nauth
tokio 1.54.2 is locked and fixed. Cargo.toml requires tokio 1.54, so a fresh resolution must not pick 1.54.0. (Locked version: 1.54.2.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0384.html
- https://github.com/tokio-rs/tokio/security/advisories/GHSA-5wjr-9356-4wc8
- https://nvd.nist.gov/vuln/detail/CVE-2026-115567
- https://github.com/tokio-rs/tokio/pull/8458
- https://github.com/tokio-rs/tokio/pull/8692
- https://github.com/tokio-rs/tokio/commit/2b4eba7833864c04ecd2f3e5f4a97ff4f6fa28d0
- https://github.com/tokio-rs/tokio/commit/5ed619bbaba87357ee5103d71b75e7c84cad99c9
- https://github.com/advisories/GHSA-5wjr-9356-4wc8
- https://osv.dev/vulnerability/RUSTSEC-2026-0384
