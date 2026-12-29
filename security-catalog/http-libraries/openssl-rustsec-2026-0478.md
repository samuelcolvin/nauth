---
id: RUSTSEC-2026-0478, GHSA-hppc-g8h3-xhp3, CVE-2026-41898
project: openssl
category: http-libraries
published: 2026-04-19
severity: high
cvss: unknown
affected: ">=0.9.24, <0.10.78"
fixed: "0.10.78"
class: cookie / session handling
relevance: low
summary: "openssl: Unchecked callback lengths in PSK and cookie callbacks (CVE-2026-41898); fixed in 0.10.78"
---

# RUSTSEC-2026-0478: Unchecked callback lengths in PSK and cookie callbacks

## What happened
The openssl crate was found to have this flaw: unchecked callback lengths in PSK and cookie callbacks. Affected versions: >=0.9.24, <0.10.78; fixed in 0.10.78. Cookie and session flaws of this kind can leak or fixate session state, or let one origin affect another.

## Relevance to nauth
nauth issues its own session cookies (src/headers.rs) but does not use this project's cookie code; the class is worth comparing against nauth's cookie attributes and parsing.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0478.html
- https://github.com/advisories/GHSA-hppc-g8h3-xhp3
- https://github.com/rust-openssl/rust-openssl/security/advisories/GHSA-hppc-g8h3-xhp3
- https://nvd.nist.gov/vuln/detail/CVE-2026-41898
- https://github.com/rust-openssl/rust-openssl/pull/2607
- https://github.com/rust-openssl/rust-openssl/commit/1d109020d98fff2fb2e45c39a373af3dff99b24c
- https://osv.dev/vulnerability/RUSTSEC-2026-0478
