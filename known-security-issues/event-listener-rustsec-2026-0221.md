---
id: RUSTSEC-2026-0221
project: event-listener
category: nauth-dependency
published: 2026-07-13
severity: unknown
cvss: unknown
affected: >=5.1.0, <5.4.2
fixed: 5.4.2
class: unsoundness (data race)
relevance: low
summary: "event-listener 5.1.0 to 5.4.1 implemented Send/Sync for StackSlot unconditionally; locked 5.4.2 is fixed"
---

# RUSTSEC-2026-0221: !Send tags can cross threads via StackSlot

## What happened
`StackSlot`, created by the `listener!` macro, was marked `Send` and `Sync` regardless of the tag type, so a `!Send` tag set with `Event::with_tag` could be moved to another thread, giving a data race in safe code. Fixed in 5.4.2.

## Relevance to nauth
event-listener 5.4.2 is locked (through moka and async-lock) and is the fixed release. (Locked version: 5.4.2.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0221.html
- https://crates.io/crates/event-listener
- https://github.com/smol-rs/event-listener/pull/163
- https://osv.dev/vulnerability/RUSTSEC-2026-0221
