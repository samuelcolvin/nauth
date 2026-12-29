---
id: RUSTSEC-2026-0037, GHSA-6xvm-j4wr-6v98, CVE-2026-31812
project: quinn-proto
category: nauth-dependency
published: 2026-03-09
severity: high
cvss: unknown
affected: ">=0.5.0, <0.11.14"
fixed: "0.11.14"
class: panic / remote DoS
relevance: low
summary: "quinn-proto: panic in quic transport parameter parsing; locked 0.11.19 is fixed and the crate is not built into nauth"
---

# RUSTSEC-2026-0037: Panic in QUIC transport parameter parsing

## What happened
In quinn-proto, an invalid transport parameter value from a peer triggered an unwrap panic. A remote QUIC peer could use this to crash or exhaust the endpoint. The fix shipped in the version listed under fixed.

## Relevance to nauth
quinn-proto 0.11.19 appears in Cargo.lock as an optional dependency (reqwest HTTP/3) but is not activated: `cargo tree -i quinn-proto` for the workspace prints nothing. The locked version also contains the fix. nauth does not speak QUIC or HTTP/3. (Locked version: 0.11.19.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0037.html
- https://github.com/quinn-rs/quinn/security/advisories/GHSA-6xvm-j4wr-6v98
- https://nvd.nist.gov/vuln/detail/CVE-2026-31812
- https://github.com/quinn-rs/quinn/pull/2559
- https://github.com/quinn-rs/quinn
- https://crates.io/crates/quinn-proto
- https://github.com/advisories/GHSA-6xvm-j4wr-6v98
- https://osv.dev/vulnerability/RUSTSEC-2026-0037
