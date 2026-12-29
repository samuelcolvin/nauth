---
id: RUSTSEC-2026-0340, CVE-2026-145176, GHSA-3g6h-r5qx-f6hq
project: quinn-proto
category: nauth-dependency
published: 2026-09-14
severity: unknown
cvss: unknown
affected: ">=0.11.0, <0.11.18"
fixed: "0.11.18"
class: panic / remote DoS
relevance: low
summary: "quinn-proto: peer min_ack_delay can panic when ack_frequency is enabled; locked 0.11.19 is fixed and the crate is not built into nauth"
---

# RUSTSEC-2026-0340: Peer min_ack_delay can panic when ACK_FREQUENCY is enabled

## What happened
In quinn-proto, peer transport parameters could make Duration::clamp run with min above max when ACK_FREQUENCY was enabled. A remote QUIC peer could use this to crash or exhaust the endpoint. The fix shipped in the version listed under fixed.

## Relevance to nauth
quinn-proto 0.11.19 appears in Cargo.lock as an optional dependency (reqwest HTTP/3) but is not activated: `cargo tree -i quinn-proto` for the workspace prints nothing. The locked version also contains the fix. nauth does not speak QUIC or HTTP/3. (Locked version: 0.11.19.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0340.html
- https://crates.io/crates/quinn-proto
- https://github.com/quinn-rs/quinn/pull/2868
- https://github.com/advisories/GHSA-3g6h-r5qx-f6hq
- https://osv.dev/vulnerability/RUSTSEC-2026-0340
