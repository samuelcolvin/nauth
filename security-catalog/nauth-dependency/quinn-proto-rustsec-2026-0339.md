---
id: RUSTSEC-2026-0339, GHSA-hmxj-32vh-65vr
project: quinn-proto
category: nauth-dependency
published: 2026-08-17
severity: unknown
cvss: unknown
affected: ">=0.6.0, <0.11.17"
fixed: "0.11.17"
class: memory exhaustion
relevance: low
summary: "quinn-proto: unbounded growth of pending connection id retirements; locked 0.11.19 is fixed and the crate is not built into nauth"
---

# RUSTSEC-2026-0339: Unbounded growth of pending connection ID retirements

## What happened
In quinn-proto, NEW_CONNECTION_ID frames naming already-retired IDs queued RETIRE_CONNECTION_ID frames without a limit. A remote QUIC peer could use this to crash or exhaust the endpoint. The fix shipped in the version listed under fixed.

## Relevance to nauth
quinn-proto 0.11.19 appears in Cargo.lock as an optional dependency (reqwest HTTP/3) but is not activated: `cargo tree -i quinn-proto` for the workspace prints nothing. The locked version also contains the fix. nauth does not speak QUIC or HTTP/3. (Locked version: 0.11.19.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0339.html
- https://crates.io/crates/quinn-proto
- https://github.com/quinn-rs/quinn/pull/2790
- https://github.com/advisories/GHSA-hmxj-32vh-65vr
- https://osv.dev/vulnerability/RUSTSEC-2026-0339
