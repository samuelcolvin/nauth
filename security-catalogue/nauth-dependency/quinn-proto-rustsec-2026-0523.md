---
id: RUSTSEC-2026-0523, GHSA-53rm-773f-4q8c
project: quinn-proto
category: nauth-dependency
published: 2026-09-30
severity: unknown
cvss: unknown
affected: ">=0.11.0, <0.11.19"
fixed: "0.11.19"
class: stream limit bypass / resource exhaustion
relevance: low
summary: "quinn-proto: max_stream_data can open streams beyond the stream limit; locked 0.11.19 is fixed and the crate is not built into nauth"
---

# RUSTSEC-2026-0523: MAX_STREAM_DATA can open streams beyond the stream limit

## What happened
In quinn-proto, a MAX_STREAM_DATA frame for a high, unopened stream ID opened every lower stream without checking the advertised limit. A remote QUIC peer could use this to crash or exhaust the endpoint. The fix shipped in the version listed under fixed.

## Relevance to nauth
quinn-proto 0.11.19 appears in Cargo.lock as an optional dependency (reqwest HTTP/3) but is not activated: `cargo tree -i quinn-proto` for the workspace prints nothing. The locked version also contains the fix. nauth does not speak QUIC or HTTP/3. (Locked version: 0.11.19.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0523.html
- https://crates.io/crates/quinn-proto
- https://github.com/quinn-rs/quinn/commit/3eb7465d9e11d7a245e99cde1a4eb872ec26d264
- https://github.com/quinn-rs/quinn/commit/73114d8289d42bd536c790fa00a9beed05a4e5fa
- https://github.com/advisories/GHSA-53rm-773f-4q8c
- https://osv.dev/vulnerability/RUSTSEC-2026-0523
