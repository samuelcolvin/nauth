---
id: GHSA-2464-fhr4-w9xw
project: Next.js
category: js-web
published: 2026-10-22
severity: critical
cvss: 9.5 (CVSS v4)
affected: next >= 10.0.0, <= 15.5.27; next >= 16.0.0, <= 16.4.0
fixed: next 15.5.28; next 16.4.1
class: RCE / code injection
relevance: low
summary: "Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used"
---

# GHSA-2464-fhr4-w9xw: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used

## What happened
A memory-related vulnerability has been discovered in an upstream library used for Image Optimization can lead to possible remote code execution (RCE) when Next.js runs on glibc-based Linux.

## Relevance to nauth
nauth cannot filter request bodies, so a pre-auth RCE in the app is reduced to an authenticated one behind nauth (or stays pre-auth on the `open:` paths of `site.access`); patching the upstream remains essential.

## References
- https://github.com/advisories/GHSA-2464-fhr4-w9xw
- https://github.com/vercel/next.js/security/advisories/GHSA-2464-fhr4-w9xw
- https://nvd.nist.gov/vuln/detail/CVE-2026-96889
- https://github.com/vercel/next.js/commit/5e3b687b5edb868b064bdc058d768a7021e7f6ad
- https://github.com/vercel/next.js/commit/9571ec899f063df6533351bec390ccb2cc0af6a3
- https://github.com/vercel/next.js/releases/tag/v15.5.28
- https://github.com/vercel/next.js/releases/tag/v16.4.1
