---
id: GHSA-2xp9-vwfh-vxw4
project: Next.js
category: js-web
published: 2026-09-08
severity: critical
cvss: 9.5 (CVSS v4)
affected: next >= 10.0.0, < 15.5.24; next >= 16.0.0, < 16.3.3
fixed: next 15.5.24; next 16.3.3
class: RCE / code injection
relevance: low
summary: "Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used"
---

# GHSA-2xp9-vwfh-vxw4: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used

## What happened
A vulnerability in the underlying libheif library used by sharp which Next.js uses for image optimization can lead to remote code execution when AVIF files are optimized. Until a fix has propagated, optimization of AVIF files is disabled.

## Relevance to nauth
nauth cannot filter request bodies, so a pre-auth RCE in the app is reduced to an authenticated one behind nauth (or stays pre-auth on the `open:` paths of `site.access`); patching the upstream remains essential.

## References
- https://github.com/advisories/GHSA-2xp9-vwfh-vxw4
- https://github.com/strukturag/libheif/security/advisories/GHSA-g89c-p67h-r497
- https://github.com/vercel/next.js/security/advisories/GHSA-2xp9-vwfh-vxw4
- https://github.com/vercel/next.js/pull/97875
- https://github.com/vercel/next.js/pull/97931
- https://github.com/vercel/next.js/commit/3a15b4ac6ac8e70b1a9b18ecc18e8434462899b3
- https://github.com/vercel/next.js/commit/409772ec807def20132d251ad48fd8d8ad4c73c2
- https://github.com/vercel/next.js/commit/7a5937a8ab20b89d0a961f75eabb11577f5d5998
