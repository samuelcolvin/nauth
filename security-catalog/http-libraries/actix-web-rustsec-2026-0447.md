---
id: RUSTSEC-2026-0447, CVE-2026-128242, GHSA-qph8-7859-gq2f, RUSTSEC-2026-0448
project: actix-web
category: http-libraries
published: 2026-11-06
severity: unknown
cvss: unknown
affected: "<4.18.2"
fixed: "4.18.2"
class: parser resource exhaustion / DoS
relevance: low
summary: "actix-web: Compressed request bodies can exhaust memory before extractor limits apply (CVE-2026-128242); fixed in 4.18.2"
---

# RUSTSEC-2026-0447: Compressed request bodies can exhaust memory before extractor limits apply

## What happened
The actix-web, actix-http crates were found to have this flaw: compressed request bodies can exhaust memory before extractor limits apply. Affected versions: <4.18.2; fixed in 4.18.2. An unauthenticated client can typically trigger this to consume CPU or memory or crash the process.

## Relevance to nauth
nauth does not use this project. Its own request parsing goes through hyper and axum extractors; the class is a reminder to keep body and header limits on every parser nauth exposes.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0447.html
- https://github.com/advisories/GHSA-qph8-7859-gq2f
- https://crates.io/crates/actix-web
- https://github.com/actix/actix-web/commit/0d0be61bd757027bfcecbc53df1b7a600f21ecd0
- https://crates.io/crates/actix-http
- https://osv.dev/vulnerability/RUSTSEC-2026-0447
