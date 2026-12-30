---
id: GHSA-53xv-5vhj-8cp3
project: Logto
category: identity
published: 2026-12-07
severity: high
cvss: 7.2
affected: "<= 1.46.0"
fixed: "1.47.0"
class: SQL injection
relevance: low
summary: "Logto Management API identity routes put the URL target into a SQL JSON path literal with incomplete escaping, allowing SQL injection."
---

# GHSA-53xv-5vhj-8cp3: SQL injection through the identity target in the Management API user identity routes

## What happened
Two Logto user queries built a JSON path string by placing an identifier-escaped value inside single quotes. Identifier escaping only handles double quotes, so a single quote in the `target` path parameter ended the literal and the rest ran as SQL. The parameter came straight from an admin API URL, and also from connector metadata during social sign-in.

## Relevance to nauth
nauth uses no SQL; it keeps records in an object store (src/store.rs). The nearest analogue is building object keys from request input in src/gateway/manage.rs and src/admin/api.rs; those ids should stay validated so a crafted id cannot address another record.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-53xv-5vhj-8cp3
