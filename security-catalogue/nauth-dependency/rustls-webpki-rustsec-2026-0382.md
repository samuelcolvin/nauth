---
id: RUSTSEC-2026-0382, CVE-2026-111943, GO-2026-6809, RUSTSEC-2026-0381
project: rustls-webpki
category: nauth-dependency
published: 2026-10-19
severity: unknown
cvss: unknown
affected: "<0.103.16; >=0.104.0-alpha.1, <0.104.0-alpha.8"
fixed: 0.103.16, 0.104.0-alpha.8
class: trust store / distrusted CA
relevance: medium
summary: "rustls-webpki before 0.103.16 accepted paths through emSign intermediates whose private keys are public; locked 0.103.17 is fixed"
---

# RUSTSEC-2026-0382: Certificate verification may accept distrusted emSign intermediates

## What happened
Private keys for some emSign intermediate CAs became publicly known. rustls-webpki versions before 0.103.16 would build certificate paths through those intermediates when the trust anchors allowed it; the fix rejects their public keys explicitly. Go's crypto/x509 shipped a matching fix (GO-2026-6809).

## Relevance to nauth
rustls-webpki 0.103.17 is locked and fixed. This affects every outbound TLS connection nauth makes. (Locked version: 0.103.17.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0382.html
- https://crates.io/crates/rustls-webpki
- https://github.com/rustls/webpki/pull/546
- https://emudhra.we-have-a-problem.com/
- https://bugzilla.mozilla.org/show_bug.cgi?id=2083449
- https://crates.io/crates/webpki-root-certs
- https://osv.dev/vulnerability/RUSTSEC-2026-0382
