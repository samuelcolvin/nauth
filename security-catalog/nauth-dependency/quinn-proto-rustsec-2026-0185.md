---
id: RUSTSEC-2026-0185, GHSA-4w2j-m93h-cj5j, CVE-2026-25800
project: quinn-proto
category: nauth-dependency
published: 2026-06-22
severity: high
cvss: 7.5
affected: "<0.11.15"
fixed: "0.11.15"
class: memory exhaustion
relevance: low
summary: "quinn-proto: memory exhaustion from unbounded out-of-order stream reassembly; locked 0.11.19 is fixed and the crate is not built into nauth"
---

# RUSTSEC-2026-0185: Memory exhaustion from unbounded out-of-order stream reassembly

## What happened
In quinn-proto, a peer sending many gapped STREAM fragments made the reassembler hold large buffer overhead. A remote QUIC peer could use this to crash or exhaust the endpoint. The fix shipped in the version listed under fixed.

## Relevance to nauth
quinn-proto 0.11.19 appears in Cargo.lock as an optional dependency (reqwest HTTP/3) but is not activated: `cargo tree -i quinn-proto` for the workspace prints nothing. The locked version also contains the fix. nauth does not speak QUIC or HTTP/3. (Locked version: 0.11.19.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0185.html
- https://github.com/quinn-rs/quinn/security/advisories/GHSA-4w2j-m93h-cj5j
- https://github.com/quinn-rs/quinn/pull/2694
- https://github.com/quinn-rs/quinn/commit/fed0321a9a672819662caab37f5662f1ad91308e
- https://github.com/quinn-rs/quinn
- https://github.com/quinn-rs/quinn/releases/tag/quinn-proto-0.11.15
- https://github.com/advisories/GHSA-4w2j-m93h-cj5j
- https://osv.dev/vulnerability/RUSTSEC-2026-0185
