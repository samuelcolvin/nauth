---
id: RUSTSEC-2026-0383, CVE-2026-111943, RUSTSEC-2026-0382
project: webpki-root-certs
category: nauth-dependency
published: 2026-10-19
severity: unknown
cvss: unknown
affected: "<0.26.11; >=0.26.12-0, <1.0.10"
fixed: 0.26.11, 1.0.10
class: trust store / distrusted CA
relevance: low
summary: "webpki-root-certs before 1.0.10 bundled the emSign ECC Root CA - G3 that chains to compromised intermediates; locked 1.0.12 is fixed"
---

# RUSTSEC-2026-0383: Bundled root certificates allow trust in distrusted emSign intermediates

## What happened
The bundled Mozilla-derived roots included `emSign ECC Root CA - G3`, which can anchor paths through emSign intermediates whose private keys leaked. Version 1.0.10 removed the root; 0.26.11 is a re-export wrapper that needs its 1.x dependency at 1.0.10 or later.

## Relevance to nauth
webpki-root-certs 1.0.12 is locked (via rustls-platform-verifier in reqwest) and is fixed. (Locked version: 1.0.12.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0383.html
- https://crates.io/crates/rustls-webpki
- https://rustsec.org/advisories/RUSTSEC-2026-0382.html
- https://github.com/rustls/webpki/pull/546
- https://emudhra.we-have-a-problem.com/
- https://bugzilla.mozilla.org/show_bug.cgi?id=2083449
- https://crates.io/crates/webpki-root-certs
- https://osv.dev/vulnerability/RUSTSEC-2026-0383
