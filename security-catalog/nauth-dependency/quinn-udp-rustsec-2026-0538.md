---
id: RUSTSEC-2026-0538, CVE-2026-145181, GHSA-6pp4-4cxf-xf88
project: quinn-udp
category: nauth-dependency
published: 2026-09-30
severity: unknown
cvss: unknown
affected: "<0.5.16; >=0.6.0, <0.6.3"
fixed: 0.5.16, 0.6.3
class: busy loop / CPU DoS
relevance: low
summary: "quinn-udp before 0.5.16 could spin on platforms using recvmsg after a truncated datagram; locked 0.5.16 is fixed and unused"
---

# RUSTSEC-2026-0538: Receive loop can spin after a truncated datagram

## What happened
On targets that read one datagram per recvmsg call (Apple without the fast datapath, the BSDs, illumos and others), a stale MSG_TRUNC flag made the loop keep issuing non-blocking reads after EAGAIN. A remote sender of oversized datagrams could keep the socket task busy. Fixed in 0.5.16 and 0.6.3.

## Relevance to nauth
quinn-udp 0.5.16 is in Cargo.lock as part of the unactivated HTTP/3 option of reqwest; it is the fixed release and is not compiled into nauth. (Locked version: 0.5.16.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0538.html
- https://crates.io/crates/quinn-udp
- https://github.com/quinn-rs/quinn/commit/462865a6c33039c26076f7077c7cd7e2f997b9cd
- https://github.com/quinn-rs/quinn/commit/6862d3dcc9a9333fc4160481b3e5e5d154d4dd36
- https://github.com/advisories/GHSA-6pp4-4cxf-xf88
- https://osv.dev/vulnerability/RUSTSEC-2026-0538
