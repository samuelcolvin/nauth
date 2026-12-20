---
id: GHSA-x5hm-3p7q-j79x
project: Janssen Project
category: identity-proxy
published: 2026-07-30
severity: high
cvss: 8.8
affected: < 2.3.0
fixed: >= 2.3.0
class: path traversal
relevance: low
summary: "Janssen Config API wrote uploaded assets to a path built from an unsanitised file name"
---

# GHSA-x5hm-3p7q-j79x: Authenticated Arbitrary File Write via Asset Filename Path Traversal in Jans Config API (CWE-22)

## What happened
The asset upload endpoint stored the client-supplied fileName and later wrote the file to a path joined from the asset directory and that name, without normalising or checking containment. A caller with only the asset write scope could use ../ sequences to write or overwrite arbitrary files the process could reach.

## Relevance to nauth
nauth accepts no file uploads. Its directory store in src/store.rs builds paths from keys nauth generates; it is worth confirming that no store key is derived from request input such as a SCIM id or email.

## References
- https://github.com/JanssenProject/jans/security/advisories/GHSA-x5hm-3p7q-j79x
