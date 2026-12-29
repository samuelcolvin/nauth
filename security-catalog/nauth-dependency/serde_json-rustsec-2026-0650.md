---
id: RUSTSEC-2026-0650
project: serde_json
category: nauth-dependency
published: 2026-12-06
severity: unknown
cvss: unknown
affected: ">=1.0.29, <1.0.157"
fixed: "1.0.157"
class: stack overflow / DoS
relevance: medium
summary: "serde_json 1.0.29 to 1.0.156 could exceed its 128-level depth limit via nested RawValue markers; locked 1.0.157 is fixed"
---

# RUSTSEC-2026-0650: Parsing Value from untrusted input can overflow the stack

## What happened
serde_json normally limits nesting to 128 levels, but input that nested its private RawValue marker could recurse past that limit and overflow the stack, aborting the process. Fixed in 1.0.157.

## Relevance to nauth
serde_json 1.0.157 is locked and fixed. nauth parses untrusted JSON (OAuth requests, provider responses), so staying on 1.0.157 or later matters. (Locked version: 1.0.157.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0650.html
- https://crates.io/crates/serde_json
- https://github.com/serde-rs/json/issues/1383
- https://osv.dev/vulnerability/RUSTSEC-2026-0650
