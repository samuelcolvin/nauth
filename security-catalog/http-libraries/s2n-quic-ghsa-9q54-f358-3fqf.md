---
id: GHSA-9q54-f358-3fqf, CVE-2026-10740
project: s2n-quic
category: http-libraries
published: 2026-08-14
severity: medium
cvss: 5.3
affected: "<1.82.0"
fixed: "1.82.0"
class: QUIC / HTTP/3 DoS or protocol flaw
relevance: low
summary: "s2n-quic: s2n-quic has excessive memory allocation (CVE-2026-10740); fixed in 1.82.0"
---

# GHSA-9q54-f358-3fqf: s2n-quic has excessive memory allocation

## What happened
The s2n-quic crate was found to have this flaw: s2n-quic has excessive memory allocation. Affected versions: <1.82.0; fixed in 1.82.0. A remote QUIC peer could use this against endpoints that enable the affected QUIC or HTTP/3 code.

## Relevance to nauth
nauth does not serve or use QUIC/HTTP/3 (quinn is only an unactivated optional dependency in Cargo.lock), and it does not use this project, so relevance is low.

## References
- https://github.com/advisories/GHSA-9q54-f358-3fqf
- https://github.com/aws/s2n-quic/security/advisories/GHSA-9q54-f358-3fqf
- https://nvd.nist.gov/vuln/detail/CVE-2026-10740
- https://aws.amazon.com/security/security-bulletins/2026-042-aws
- https://github.com/aws/s2n-quic
- https://osv.dev/vulnerability/GHSA-9q54-f358-3fqf
