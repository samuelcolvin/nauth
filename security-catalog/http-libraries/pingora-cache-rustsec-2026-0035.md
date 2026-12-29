---
id: RUSTSEC-2026-0035, GHSA-f93w-pcj3-rggc, CVE-2026-2836
project: pingora-cache
category: http-libraries
published: 2026-03-04
severity: high
cvss: unknown
affected: "<0.8.0"
fixed: "0.8.0"
class: other
relevance: low
summary: "pingora-cache: Cache poisoning via insecure-by-default cache key (CVE-2026-2836); fixed in 0.8.0"
---

# RUSTSEC-2026-0035: Cache poisoning via insecure-by-default cache key

## What happened
The pingora-cache crate was found to have this flaw: cache poisoning via insecure-by-default cache key. Affected versions: <0.8.0; fixed in 0.8.0. See the advisory for details of the impact.

## Relevance to nauth
nauth does not use this project; no direct relevance found.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0035.html
- https://github.com/advisories/GHSA-f93w-pcj3-rggc
- https://github.com/cloudflare/pingora/security/advisories/GHSA-f93w-pcj3-rggc
- https://nvd.nist.gov/vuln/detail/CVE-2026-2836
- https://github.com/cloudflare/pingora
- https://osv.dev/vulnerability/RUSTSEC-2026-0035
