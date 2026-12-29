---
id: RUSTSEC-2026-0349, GHSA-w44r-93j7-qv28, CVE-2026-123611
project: rustls
category: nauth-dependency
published: 2026-10-14
severity: low
cvss: 3.7
affected: "<0.23.46"
fixed: "0.23.46"
class: TLS downgrade (post-quantum key share)
relevance: medium
summary: "rustls before 0.23.46 cached the group from an unauthenticated ServerHello, letting an attacker force later X25519-only key shares; locked 0.23.49 is fixed"
---

# RUSTSEC-2026-0349: Unauthenticated ServerHello can downgrade later connections to classical key exchange

## What happened
The rustls client remembered the server-selected key exchange group per server name when it saw the ServerHello, before the server was authenticated. A network attacker could answer once selecting X25519 and drop the connection; later ClientHellos to that name then offered only an X25519 share, and if the real server accepted it the session used classical-only key exchange instead of X25519MLKEM768. Fixed in 0.23.46.

## Relevance to nauth
rustls 0.23.49 is locked and fixed. nauth's outbound TLS (OAuth providers, object stores, logfire) goes through this client. (Locked version: 0.23.49.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0349.html
- https://github.com/rustls/rustls/security/advisories/GHSA-w44r-93j7-qv28
- https://github.com/rustls/rustls/pull/3355
- https://github.com/rustls/rustls/commit/8fa0dc5d517a63411ad1e528249bdf5b098ae5e4
- https://github.com/rustls/rustls/commit/f04804fa13341a9b1dc02b5d1dd8a746f2c4b7fb
- https://github.com/rustls/rustls
- https://github.com/rustls/rustls/releases/tag/v/0.23.46
- https://github.com/advisories/GHSA-w44r-93j7-qv28
- https://osv.dev/vulnerability/RUSTSEC-2026-0349
