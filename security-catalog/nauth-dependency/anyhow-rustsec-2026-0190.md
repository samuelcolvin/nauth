---
id: RUSTSEC-2026-0190
project: anyhow
category: nauth-dependency
published: 2026-06-25
severity: unknown
cvss: unknown
affected: "<1.0.103"
fixed: "1.0.103"
class: unsoundness (undefined behaviour)
relevance: low
summary: "anyhow before 1.0.103 created an aliasing-violating mutable reference in downcast_mut after context(); locked 1.0.105 is fixed"
---

# RUSTSEC-2026-0190: Unsound Error::downcast_mut() after Error::context

## What happened
Calling `Error::downcast_mut` on an `anyhow::Error` that had context attached through `Error::context` built the returned mutable reference through a shared one, which breaks Rust aliasing rules and is undefined behaviour reachable from safe code. It is an unsoundness bug, not a remotely triggerable flaw. Fixed in 1.0.103.

## Relevance to nauth
anyhow 1.0.105 is in Cargo.lock only as a build-time dependency of the prost-derive proc macro. The locked version is past the fix, and nauth does not call anyhow itself. (Locked version: 1.0.105.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0190.html
- https://crates.io/crates/anyhow
- https://github.com/dtolnay/anyhow/issues/451
- https://osv.dev/vulnerability/RUSTSEC-2026-0190
