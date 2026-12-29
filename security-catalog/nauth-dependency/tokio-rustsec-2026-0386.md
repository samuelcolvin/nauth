---
id: RUSTSEC-2026-0386
project: tokio
category: nauth-dependency
published: 2026-10-13
severity: unknown
cvss: unknown
affected: ">=0.3.2, <1.51.6; >=1.52.0, <1.53.3"
fixed: 1.51.6, 1.53.3
class: I/O safety unsoundness
relevance: low
summary: "tokio AsyncFd::new accepted any AsRawFd, violating I/O safety; fixed in 1.51.6/1.53.3, locked 1.54.2 is outside the affected ranges"
---

# RUSTSEC-2026-0386: AsyncFd constructors violate I/O safety

## What happened
`AsyncFd` safe constructors took any `T: AsRawFd` without proof of ownership, so safe code could wrap closed or foreign file descriptors and obtain `BorrowedFd`s for them, breaking Rust's I/O safety guarantees. Fixed in 1.51.6 and 1.53.3.

## Relevance to nauth
tokio 1.54.2 is locked and is not in the affected ranges; nauth does not use AsyncFd. (Locked version: 1.54.2.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0386.html
- https://crates.io/crates/tokio
- https://github.com/tokio-rs/tokio/pull/8587
- https://github.com/tokio-rs/tokio/issues/8538
- https://github.com/tokio-rs/tokio/issues/8539
- https://osv.dev/vulnerability/RUSTSEC-2026-0386
