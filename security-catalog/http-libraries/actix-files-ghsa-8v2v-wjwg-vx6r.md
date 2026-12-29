---
id: GHSA-8v2v-wjwg-vx6r, CVE-2026-72814
project: actix-files
category: http-libraries
published: 2026-02-06
severity: medium
cvss: unknown
affected: "<0.6.10"
fixed: "0.6.10"
class: parser resource exhaustion / DoS
relevance: low
summary: "actix-files: actix-files has a possible exposure of information vulnerability (CVE-2026-72814); fixed in 0.6.10"
---

# GHSA-8v2v-wjwg-vx6r: actix-files has a possible exposure of information vulnerability

## What happened
The actix-files crate was found to have this flaw: actix-files has a possible exposure of information vulnerability. Affected versions: <0.6.10; fixed in 0.6.10. An unauthenticated client can typically trigger this to consume CPU or memory or crash the process.

## Relevance to nauth
nauth does not use this project. Its own request parsing goes through hyper and axum extractors; the class is a reminder to keep body and header limits on every parser nauth exposes.

## References
- https://github.com/advisories/GHSA-8v2v-wjwg-vx6r
- https://github.com/actix/actix-web/security/advisories/GHSA-8v2v-wjwg-vx6r
- https://github.com/actix/actix-web
- https://github.com/actix/actix-web/blob/fba766b4beb92278665d58815c94d336015225c5/actix-files/src/files.rs#L104
- https://github.com/actix/actix-web/blob/fba766b4beb92278665d58815c94d336015225c5/actix-files/src/files.rs#L38
- https://osv.dev/vulnerability/GHSA-8v2v-wjwg-vx6r
