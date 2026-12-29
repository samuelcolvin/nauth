---
id: RUSTSEC-2026-0649
project: serde_json
category: nauth-dependency
published: 2026-12-06
severity: unknown
cvss: unknown
affected: ">=1.0.131, <1.0.157"
fixed: "1.0.157"
class: JSON injection
relevance: medium
summary: "serde_json 1.0.131 to 1.0.156 let a crafted map produce a RawValue that is not one valid JSON value; locked 1.0.157 is fixed"
---

# RUSTSEC-2026-0649: Deserializing RawValue from Map skips JSON validation

## What happened
When code deserialized `serde_json::value::RawValue` out of an untrusted `Map<String, Value>`, a magic private key could make the RawValue hold arbitrary text, including commas, so re-embedding it in another JSON document could inject extra fields. Fixed in 1.0.157.

## Relevance to nauth
serde_json 1.0.157 is locked and fixed; nauth does not use RawValue. (Locked version: 1.0.157.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0649.html
- https://crates.io/crates/serde_json
- https://github.com/serde-rs/json/issues/1382
- https://osv.dev/vulnerability/RUSTSEC-2026-0649
