---
id: RUSTSEC-2026-0594, GHSA-8wcq-xq25-7fhm, CVE-2026-140014
project: cookie
category: http-libraries
published: 2026-11-23
severity: medium
cvss: 6.5
affected: ">=0.11.3, <0.12.0; >=0.14.0, <0.18.3"
fixed: 0.12.0, 0.18.3
class: cookie / session handling
relevance: low
summary: "cookie: Private cookie nonces can repeat in processes that fork (CVE-2026-140014); fixed in 0.12.0, 0.18.3"
---

# RUSTSEC-2026-0594: Private cookie nonces can repeat in processes that fork

## What happened
The cookie crate was found to have this flaw: private cookie nonces can repeat in processes that fork. Affected versions: >=0.11.3, <0.12.0; >=0.14.0, <0.18.3; fixed in 0.12.0, 0.18.3. Cookie and session flaws of this kind can leak or fixate session state, or let one origin affect another.

## Relevance to nauth
nauth issues its own session cookies (src/headers.rs) but does not use this project's cookie code; the class is worth comparing against nauth's cookie attributes and parsing.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0594.html
- https://github.com/advisories/GHSA-8wcq-xq25-7fhm
- https://github.com/rwf2/cookie-rs/security/advisories/GHSA-8wcq-xq25-7fhm
- https://nvd.nist.gov/vuln/detail/CVE-2026-140014
- https://github.com/rwf2/cookie-rs/commit/4a5e0f31fa18731cb8270090f1d173679bca913c
- https://github.com/rwf2/cookie-rs/commit/98de6032defb10ad5e49d83fa1a9bbed1873cbe4
- https://osv.dev/vulnerability/RUSTSEC-2026-0594
