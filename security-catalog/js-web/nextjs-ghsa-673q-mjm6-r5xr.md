---
id: GHSA-673q-mjm6-r5xr
project: Next.js
category: js-web
published: 2026-10-22
severity: critical
cvss: 9.5 (CVSS v4)
affected: next >= 16.0.0, <= 16.4.0
fixed: next 16.4.1
class: RCE / code injection
relevance: low
summary: "Next.js: Unauthenticated Remote Code Execution in `use cache` functions returning typed arrays"
---

# GHSA-673q-mjm6-r5xr: Next.js: Unauthenticated Remote Code Execution in `use cache` functions returning typed arrays

## What happened
A vulnerability in applications using App router with Cache Component can lead to remote code execution. The application needs to have a use cache function that returns multiple typed arrays.

## Relevance to nauth
nauth cannot filter request bodies, so a pre-auth RCE in the app is reduced to an authenticated one behind nauth (or stays pre-auth on the `open:` paths of `site.access`); patching the upstream remains essential.

## References
- https://github.com/advisories/GHSA-673q-mjm6-r5xr
- https://github.com/vercel/next.js/security/advisories/GHSA-673q-mjm6-r5xr
- https://github.com/vercel/next.js/commit/a4cea6aec5da89d116b8960e113189cf51745d2f
- https://github.com/vercel/next.js/releases/tag/v16.4.1
