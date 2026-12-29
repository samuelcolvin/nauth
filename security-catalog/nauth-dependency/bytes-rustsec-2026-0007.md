---
id: RUSTSEC-2026-0007, GHSA-434x-w66g-qw3r, CVE-2026-25541
project: bytes
category: nauth-dependency
published: 2026-02-03
severity: medium
cvss: unknown
affected: ">=1.2.1, <1.11.1"
fixed: "1.11.1"
class: integer overflow / memory safety
relevance: low
summary: "bytes BytesMut::reserve could overflow and record a capacity larger than the allocation; fixed in 1.11.1, locked 1.12.2 is not affected"
---

# RUSTSEC-2026-0007: Integer overflow in BytesMut::reserve

## What happened
In the reclaim path of `BytesMut::reserve`, an unchecked addition could wrap in release builds, leaving the buffer believing it had more capacity than was allocated. Later calls such as `spare_capacity_mut()` could then produce out-of-bounds slices. Reaching it needs very large requested sizes. Affected 1.2.1 up to 1.11.1.

## Relevance to nauth
bytes is used everywhere in nauth's HTTP stack (hyper, h2, axum, reqwest) and directly. The locked 1.12.2 contains the fix. (Locked version: 1.12.2.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0007.html
- https://github.com/tokio-rs/bytes/security/advisories/GHSA-434x-w66g-qw3r
- https://nvd.nist.gov/vuln/detail/CVE-2026-25541
- https://github.com/tokio-rs/bytes/commit/d0293b0e35838123c51ca5dfdf468ecafee4398f
- https://github.com/tokio-rs/bytes
- https://github.com/tokio-rs/bytes/releases/tag/v1.11.1
- https://github.com/advisories/GHSA-434x-w66g-qw3r
- https://osv.dev/vulnerability/RUSTSEC-2026-0007
