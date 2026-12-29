---
id: RUSTSEC-2026-0343, GHSA-ppcp-v39w-8jq2
project: quinn-proto
category: nauth-dependency
published: 2026-09-14
severity: unknown
cvss: unknown
affected: ">=0.11.17, <0.11.18"
fixed: "0.11.18"
class: panic / DoS
relevance: low
summary: "quinn-proto: outgoing datagram accounting can panic the sender; locked 0.11.19 is fixed and the crate is not built into nauth"
---

# RUSTSEC-2026-0343: Outgoing datagram accounting can panic the sender

## What happened
In quinn-proto, evicted datagram sizes were subtracted twice on the drop-oldest path, leading to underflow and a panic. A remote QUIC peer could use this to crash or exhaust the endpoint. The fix shipped in the version listed under fixed.

## Relevance to nauth
quinn-proto 0.11.19 appears in Cargo.lock as an optional dependency (reqwest HTTP/3) but is not activated: `cargo tree -i quinn-proto` for the workspace prints nothing. The locked version also contains the fix. nauth does not speak QUIC or HTTP/3. (Locked version: 0.11.19.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0343.html
- https://crates.io/crates/quinn-proto
- https://github.com/quinn-rs/quinn/pull/2806
- https://github.com/advisories/GHSA-ppcp-v39w-8jq2
- https://osv.dev/vulnerability/RUSTSEC-2026-0343
