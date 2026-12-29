---
id: RUSTSEC-2026-0659
project: serde_json
category: nauth-dependency
published: 2026-12-06
severity: unknown
cvss: unknown
affected: ">=1.0.105, <1.0.156"
fixed: "1.0.156"
class: unsoundness (invalid UTF-8 String)
relevance: medium
summary: "serde_json 1.0.105 to 1.0.155 built a non-UTF-8 error string for bool map keys starting with non-ASCII; locked 1.0.157 is fixed"
---

# RUSTSEC-2026-0659: Deserializing bool map keys can produce a non-UTF-8 error message

## What happened
Deserializing JSON directly into a map with `bool` keys produced an error message that was not valid UTF-8 if a key started with a non-ASCII character, which is undefined behaviour for a Rust `String`. Fixed in 1.0.156.

## Relevance to nauth
serde_json 1.0.157 is locked and fixed; nauth has no bool-keyed maps. (Locked version: 1.0.157.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0659.html
- https://crates.io/crates/serde_json
- https://github.com/serde-rs/json/issues/1364
- https://osv.dev/vulnerability/RUSTSEC-2026-0659
