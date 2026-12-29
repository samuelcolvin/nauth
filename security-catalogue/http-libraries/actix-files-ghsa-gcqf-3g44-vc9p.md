---
id: GHSA-gcqf-3g44-vc9p, CVE-2026-72813
project: actix-files
category: http-libraries
published: 2026-02-06
severity: medium
cvss: unknown
affected: "<0.6.10"
fixed: "0.6.10"
class: parser resource exhaustion / DoS
relevance: low
summary: "actix-files: [actix-files] Panic triggered by empty Range header in GET request for static file (CVE-2026-72813); fixed in 0.6.10"
---

# GHSA-gcqf-3g44-vc9p: [actix-files] Panic triggered by empty Range header in GET request for static file

## What happened
The actix-files crate was found to have this flaw: [actix-files] Panic triggered by empty Range header in GET request for static file. Affected versions: <0.6.10; fixed in 0.6.10. An unauthenticated client can typically trigger this to consume CPU or memory or crash the process.

## Relevance to nauth
nauth does not use this project. Its own request parsing goes through hyper and axum extractors; the class is a reminder to keep body and header limits on every parser nauth exposes.

## References
- https://github.com/advisories/GHSA-gcqf-3g44-vc9p
- https://github.com/actix/actix-web/security/advisories/GHSA-gcqf-3g44-vc9p
- https://github.com/actix/actix-web
- https://github.com/actix/actix-web/blob/0383f4bdd1210e726143ca1ebcf01169b67a4b6c/actix-files/src/named.rs#L530-L535
- https://osv.dev/vulnerability/GHSA-gcqf-3g44-vc9p
