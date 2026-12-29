---
id: RUSTSEC-2026-0676, CVE-2026-150127, GHSA-9g5v-63jp-xm85
project: s2n-quic
category: http-libraries
published: 2026-12-11
severity: unknown
cvss: unknown
affected: "<1.93.0"
fixed: "1.93.0"
class: QUIC / HTTP/3 DoS or protocol flaw
relevance: low
summary: "s2n-quic: Resource exhaustion via crafted QUIC frames (CVE-2026-150127); fixed in 1.93.0"
---

# RUSTSEC-2026-0676: Resource exhaustion via crafted QUIC frames

## What happened
The s2n-quic crate was found to have this flaw: resource exhaustion via crafted QUIC frames. Affected versions: <1.93.0; fixed in 1.93.0. A remote QUIC peer could use this against endpoints that enable the affected QUIC or HTTP/3 code.

## Relevance to nauth
nauth does not serve or use QUIC/HTTP/3 (quinn is only an unactivated optional dependency in Cargo.lock), and it does not use this project, so relevance is low.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0676.html
- https://github.com/advisories/GHSA-9g5v-63jp-xm85
- https://crates.io/crates/s2n-quic
- https://github.com/aws/s2n-quic/commit/724647c8bf5e3cc19bc30040c9928ca48bf6b722
- https://osv.dev/vulnerability/RUSTSEC-2026-0676
