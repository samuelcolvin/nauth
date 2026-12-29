---
id: GHSA-cwv4-h3j5-w3cf
project: rama
category: http-libraries
published: 2026-07-07
severity: low
cvss: 3.7
affected: "<0.3.0-rc.1"
fixed: 0.3.0-rc.1
class: URL / path parsing
relevance: medium
summary: "rama: rama has Stored XSS in ServeDir HTML directory listing via unescaped file names and URI path; fixed in 0.3.0-rc.1"
---

# GHSA-cwv4-h3j5-w3cf: rama has Stored XSS in ServeDir HTML directory listing via unescaped file names and URI path

## What happened
The rama crate was found to have this flaw: rama has Stored XSS in ServeDir HTML directory listing via unescaped file names and URI path. Affected versions: <0.3.0-rc.1; fixed in 0.3.0-rc.1. Parsing differences in URLs or paths let attackers slip past prefix-based rules, traverse directories, or get open redirects.

## Relevance to nauth
nauth matches request paths against public-path rules and validates OAuth redirect URIs with the url crate (2.5.9); it does not use this project, but the class is directly relevant to its own path and redirect checks.

## References
- https://github.com/advisories/GHSA-cwv4-h3j5-w3cf
- https://github.com/plabayo/rama/security/advisories/GHSA-cwv4-h3j5-w3cf
- https://github.com/plabayo/rama/commit/89ddff578fd78bbebec99482d7030f28c07757a3
- https://github.com/plabayo/rama
- https://osv.dev/vulnerability/GHSA-cwv4-h3j5-w3cf
