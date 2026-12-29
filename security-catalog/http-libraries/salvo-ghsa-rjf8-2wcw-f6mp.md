---
id: GHSA-rjf8-2wcw-f6mp, CVE-2026-22256
project: salvo
category: http-libraries
published: 2026-01-08
severity: high
cvss: 8.8
affected: "<0.88.1"
fixed: "0.88.1"
class: HTML escaping / XSS
relevance: low
summary: "salvo: Salvo is vulnerable to reflected XSS in the list_html function (CVE-2026-22256); fixed in 0.88.1"
---

# GHSA-rjf8-2wcw-f6mp: Salvo is vulnerable to reflected XSS in the list_html function

## What happened
The salvo crate was found to have this flaw: salvo is vulnerable to reflected XSS in the list_html function. Affected versions: <0.88.1; fixed in 0.88.1. Escaping mistakes let attacker-controlled data run as script in a victim's browser.

## Relevance to nauth
nauth renders its sign-in and consent pages with minijinja; it does not use this project, but autoescaping in those templates covers the same class.

## References
- https://github.com/advisories/GHSA-rjf8-2wcw-f6mp
- https://github.com/salvo-rs/salvo/security/advisories/GHSA-rjf8-2wcw-f6mp
- https://nvd.nist.gov/vuln/detail/CVE-2026-22256
- https://github.com/salvo-rs/salvo
- https://github.com/salvo-rs/salvo/blob/16efeba312a274739606ce76366d921768628654/crates/serve-static/src/dir.rs#L593
- https://osv.dev/vulnerability/GHSA-rjf8-2wcw-f6mp
