---
id: GHSA-pp9r-xg4c-8j4x, CVE-2026-33241
project: salvo
category: http-libraries
published: 2026-03-19
severity: high
cvss: unknown
affected: "<0.89.3"
fixed: "0.89.3"
class: parser resource exhaustion / DoS
relevance: low
summary: "salvo: Salvo Affected by Denial of Service via Unbounded Memory Allocation in Form Data Parsing (CVE-2026-33241); fixed in 0.89.3"
---

# GHSA-pp9r-xg4c-8j4x: Salvo Affected by Denial of Service via Unbounded Memory Allocation in Form Data Parsing

## What happened
The salvo crate was found to have this flaw: salvo Affected by Denial of Service via Unbounded Memory Allocation in Form Data Parsing. Affected versions: <0.89.3; fixed in 0.89.3. An unauthenticated client can typically trigger this to consume CPU or memory or crash the process.

## Relevance to nauth
nauth does not use this project. Its own request parsing goes through hyper and axum extractors; the class is a reminder to keep body and header limits on every parser nauth exposes.

## References
- https://github.com/advisories/GHSA-pp9r-xg4c-8j4x
- https://github.com/salvo-rs/salvo/security/advisories/GHSA-pp9r-xg4c-8j4x
- https://nvd.nist.gov/vuln/detail/CVE-2026-33241
- https://github.com/salvo-rs/salvo
- https://github.com/salvo-rs/salvo/releases/tag/v0.89.3
- https://osv.dev/vulnerability/GHSA-pp9r-xg4c-8j4x
