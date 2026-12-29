---
id: GHSA-7v42-g35v-xrch, CVE-2026-26275
project: httpsig-hyper
category: http-libraries
published: 2026-02-17
severity: high
cvss: 7.5
affected: "<0.0.23"
fixed: "0.0.23"
class: authentication / authorization bypass
relevance: low
summary: "httpsig-hyper: Improper Digest Verification in httpsig-hyper May Allow Message Integrity Bypass (CVE-2026-26275); fixed in 0.0.23"
---

# GHSA-7v42-g35v-xrch: Improper Digest Verification in httpsig-hyper May Allow Message Integrity Bypass

## What happened
The httpsig-hyper crate was found to have this flaw: improper Digest Verification in httpsig-hyper May Allow Message Integrity Bypass. Affected versions: <0.0.23; fixed in 0.0.23. Flaws of this kind can let an attacker skip an authentication or authorization step, or leak credentials to the wrong party.

## Relevance to nauth
nauth is an authentication proxy, so auth-bypass classes in other HTTP stacks are useful review prompts, but it shares no code with this project.

## References
- https://github.com/advisories/GHSA-7v42-g35v-xrch
- https://github.com/junkurihara/httpsig-rs/security/advisories/GHSA-7v42-g35v-xrch
- https://nvd.nist.gov/vuln/detail/CVE-2026-26275
- https://github.com/junkurihara/httpsig-rs/pull/14
- https://github.com/junkurihara/httpsig-rs/pull/15
- https://osv.dev/vulnerability/GHSA-7v42-g35v-xrch
