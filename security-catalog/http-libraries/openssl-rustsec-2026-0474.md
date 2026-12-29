---
id: RUSTSEC-2026-0474, GHSA-xp3w-r5p5-63rr, CVE-2026-42327
project: openssl
category: http-libraries
published: 2026-05-04
severity: high
cvss: unknown
affected: ">=0.9.7, <0.10.79"
fixed: "0.10.79"
class: TLS / X.509 validation
relevance: low
summary: "openssl: `X509Ref::ocsp_responders` can produce a `&str` that is not valid UTF-8 (CVE-2026-42327); fixed in 0.10.79"
---

# RUSTSEC-2026-0474: `X509Ref::ocsp_responders` can produce a `&str` that is not valid UTF-8

## What happened
The openssl crate was found to have this flaw: `X509Ref::ocsp_responders` can produce a `&str` that is not valid UTF-8. Affected versions: >=0.9.7, <0.10.79; fixed in 0.10.79. TLS and certificate flaws can let an attacker impersonate a server, downgrade a connection, or crash a TLS endpoint.

## Relevance to nauth
nauth uses rustls 0.23.49 with aws-lc-rs and rustls-webpki for TLS; it shares no code with this project.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0474.html
- https://github.com/advisories/GHSA-xp3w-r5p5-63rr
- https://github.com/rust-openssl/rust-openssl/security/advisories/GHSA-xp3w-r5p5-63rr
- https://nvd.nist.gov/vuln/detail/CVE-2026-42327
- https://github.com/rust-openssl/rust-openssl
- https://crates.io/crates/openssl
- https://osv.dev/vulnerability/RUSTSEC-2026-0474
