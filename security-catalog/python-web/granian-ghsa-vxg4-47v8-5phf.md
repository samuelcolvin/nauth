---
id: GHSA-vxg4-47v8-5phf
project: granian
category: python-web
published: 2026-10-28
severity: medium
cvss: 5.3
affected: "2.8.4"
fixed: "2.8.5"
class: path traversal (prefix match)
relevance: high
summary: "Windows static file serving exposes sibling directories sharing the mount prefix"
---

# GHSA-vxg4-47v8-5phf: Windows static file serving exposes sibling directories sharing the mount prefix

## What happened
On Windows, Granian 2.8.4 matched static mounts by string prefix, so with a mount at C:\site\static a request for /static-private/secret.txt served a file from C:\site\static-private. The containment check did not require a path separator after the prefix.

## Relevance to nauth
nauth's public_paths are prefix matches, the same bug shape: a public prefix /static must not also match /static-private. nauth already handles this: public_match in src/config.rs requires either an exact match or a following / unless the configured prefix itself ends in /.

## References
- https://github.com/emmett-framework/granian/security/advisories/GHSA-vxg4-47v8-5phf
