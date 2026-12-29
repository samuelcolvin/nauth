---
id: RUSTSEC-2026-0486, GHSA-jh2m-fhpj-3vr7
project: rustix
category: nauth-dependency
published: 2026-10-27
severity: unknown
cvss: unknown
affected: ">=1.0.0, <1.1.6"
fixed: "1.1.6"
class: unsoundness (uninitialized memory)
relevance: low
summary: "rustix 1.0.0 to 1.1.5 set Vec length past capacity on zero-length xattr queries; locked 1.1.6 is fixed"
---

# RUSTSEC-2026-0486: xattr functions mark unwritten bytes initialized for zero-length buffers

## What happened
rustix's getxattr/listxattr family marked as initialized as many bytes as the kernel reported, even when the buffer was empty and the call was only a size query, which could set a Vec length past its capacity. Fixed in 1.1.6.

## Relevance to nauth
rustix 1.1.6 is locked (dev-dependency via tempfile) and is the fixed release. (Locked version: 1.1.6.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0486.html
- https://crates.io/crates/rustix
- https://github.com/bytecodealliance/rustix/commit/8e6aaa6713d2bb64b1fdd8c472e3a32a10a76d70
- https://github.com/advisories/GHSA-jh2m-fhpj-3vr7
- https://osv.dev/vulnerability/RUSTSEC-2026-0486
