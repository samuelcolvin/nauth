---
id: RUSTSEC-2026-0479, GHSA-xmgf-hq76-4vx2, CVE-2026-41677
project: openssl
category: http-libraries
published: 2026-04-19
severity: low
cvss: unknown
affected: ">=0.9.0, <0.10.78"
fixed: "0.10.78"
class: authentication / authorization bypass
relevance: low
summary: "openssl: Out-of-bounds read when a PEM password callback returns an oversized length (CVE-2026-41677); fixed in 0.10.78"
---

# RUSTSEC-2026-0479: Out-of-bounds read when a PEM password callback returns an oversized length

## What happened
The openssl crate was found to have this flaw: out-of-bounds read when a PEM password callback returns an oversized length. Affected versions: >=0.9.0, <0.10.78; fixed in 0.10.78. Flaws of this kind can let an attacker skip an authentication or authorization step, or leak credentials to the wrong party.

## Relevance to nauth
nauth is an authentication proxy, so auth-bypass classes in other HTTP stacks are useful review prompts, but it shares no code with this project.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0479.html
- https://github.com/advisories/GHSA-xmgf-hq76-4vx2
- https://github.com/rust-openssl/rust-openssl/security/advisories/GHSA-xmgf-hq76-4vx2
- https://nvd.nist.gov/vuln/detail/CVE-2026-41677
- https://github.com/rust-openssl/rust-openssl/pull/2605
- https://github.com/rust-openssl/rust-openssl/commit/5af6895c907773699f37f583f409b862284062b1
- https://osv.dev/vulnerability/RUSTSEC-2026-0479
