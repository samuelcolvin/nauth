---
id: GHSA-8m2q-mx4w-gx5x
project: Elysia
category: js-web
published: 2026-11-24
severity: critical
cvss: 9.8 (CVSS v3)
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: header / response injection
relevance: low
summary: "fileType AOT path missed in the GHSA-gmm9 fix"
---

# GHSA-8m2q-mx4w-gx5x: fileType AOT path missed in the GHSA-gmm9 fix

## What happened
GHSA-gmm9 got patched in 1.4.30 for schema defaults, but fileType codegen still does c.body.${k} with zero escaping. If you control the File field name you get RCE on upload.

## Relevance to nauth
nauth streams responses such as SSE through unchanged; it neither adds nor removes this injection risk, which lives in how the app builds event fields.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-8m2q-mx4w-gx5x
- https://github.com/advisories/GHSA-8m2q-mx4w-gx5x
