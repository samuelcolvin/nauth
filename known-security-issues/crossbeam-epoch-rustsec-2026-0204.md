---
id: RUSTSEC-2026-0204
project: crossbeam-epoch
category: nauth-dependency
published: 2026-07-06
severity: unknown
cvss: unknown
affected: >=0.9.0, <0.9.20
fixed: 0.9.20
class: unsoundness (invalid pointer dereference)
relevance: low
summary: "crossbeam-epoch 0.9.0 to 0.9.19 dereferenced the pointer when formatting Atomic/Shared; locked 0.9.21 is fixed"
---

# RUSTSEC-2026-0204: Invalid pointer dereference in fmt::Pointer for Atomic and Shared

## What happened
The pointer-formatting impls for `Atomic` and `Shared` dereferenced the underlying pointer, so formatting a null or dangling one read invalid memory. Fixed in 0.9.20.

## Relevance to nauth
crossbeam-epoch 0.9.21 (via moka, used for nauth's caches) is locked, which is past the fix. nauth does not format these types. (Locked version: 0.9.21.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0204.html
- https://crates.io/crates/crossbeam-epoch
- https://github.com/crossbeam-rs/crossbeam/pull/1276
- https://osv.dev/vulnerability/RUSTSEC-2026-0204
