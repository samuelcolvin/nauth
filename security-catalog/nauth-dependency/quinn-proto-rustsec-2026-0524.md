---
id: RUSTSEC-2026-0524, GHSA-wppq-2f6r-wfvm
project: quinn-proto
category: nauth-dependency
published: 2026-09-30
severity: unknown
cvss: unknown
affected: ">=0.11.0, <0.11.19"
fixed: "0.11.19"
class: panic / memory exhaustion
relevance: low
summary: "quinn-proto: long retry token can panic or exhaust memory in a client; locked 0.11.19 is fixed and the crate is not built into nauth"
---

# RUSTSEC-2026-0524: Long Retry token can panic or exhaust memory in a client

## What happened
In quinn-proto, a client kept an arbitrarily long Retry token and then computed an impossible packet size, panicking or attempting a >10 GiB allocation. A remote QUIC peer could use this to crash or exhaust the endpoint. The fix shipped in the version listed under fixed.

## Relevance to nauth
quinn-proto 0.11.19 appears in Cargo.lock as an optional dependency (reqwest HTTP/3) but is not activated: `cargo tree -i quinn-proto` for the workspace prints nothing. The locked version also contains the fix. nauth does not speak QUIC or HTTP/3. (Locked version: 0.11.19.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0524.html
- https://crates.io/crates/quinn-proto
- https://github.com/quinn-rs/quinn/commit/3bba467893ceff64d6cda0b3a2c51a1429e10372
- https://github.com/quinn-rs/quinn/commit/d45b5136ed1d5b2b04ff6456443c0662acf1d0d3
- https://github.com/quinn-rs/quinn/commit/74c33ff75281d7751488e410e21e4f030782b655
- https://github.com/quinn-rs/quinn/commit/a6e78d1c8bf28630f1e92fbcc38f60e0a134b01a
- https://github.com/advisories/GHSA-wppq-2f6r-wfvm
- https://osv.dev/vulnerability/RUSTSEC-2026-0524
