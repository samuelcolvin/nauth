---
id: RUSTSEC-2026-0543
project: chrono
category: nauth-dependency
published: 2026-09-14
severity: unknown
cvss: unknown
affected: all versions
fixed: none
class: unmaintained crate (informational)
relevance: high
summary: "RustSec marks chrono as unmaintained (all versions); locked chrono 0.4.46 is pulled in by object_store"
---

# RUSTSEC-2026-0543: chrono is unmaintained

## What happened
RustSec published an informational advisory stating that chrono is no longer maintained and recommending jiff or time instead. It does not describe a specific vulnerability; the risk is that future bugs will not be fixed.

## Relevance to nauth
chrono 0.4.46 is locked and, as an unmaintained-crate notice covering all versions, it applies. It comes in only through object_store 0.14.3 (timestamps in object metadata); nauth does not use chrono directly. cargo audit/deny will report it until object_store moves off chrono. (Locked version: 0.4.46.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0543.html
- https://crates.io/crates/chrono
- https://github.com/chronotope/chrono/issues/1768
- https://osv.dev/vulnerability/RUSTSEC-2026-0543
