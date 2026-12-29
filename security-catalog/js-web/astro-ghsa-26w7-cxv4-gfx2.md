---
id: GHSA-26w7-cxv4-gfx2
project: Astro
category: js-web
published: 2026-09-08
severity: critical
cvss: 9.8 (CVSS v3)
affected: astro < 7.2.8
fixed: astro 7.2.8
class: RCE / code injection
relevance: low
summary: "Astro: Remote code execution through AVIF image optimization"
---

# GHSA-26w7-cxv4-gfx2: Astro: Remote code execution through AVIF image optimization

## What happened
A vulnerability in libheif, used by the default Sharp image service in Astro, can lead to remote code execution when a malicious AVIF image is optimized. Projects are affected when an attacker can cause Astro to process an untrusted AVIF image. The fix was released in Astro 7.2.8, which requires Sharp 0.35.4.

## Relevance to nauth
nauth cannot filter request bodies, so a pre-auth RCE in the app is reduced to an authenticated one behind nauth (or stays pre-auth on the `open:` paths of `site.access`); patching the upstream remains essential.

## References
- https://github.com/advisories/GHSA-26w7-cxv4-gfx2
- https://github.com/strukturag/libheif/security/advisories/GHSA-g89c-p67h-r497
- https://github.com/withastro/astro/security/advisories/GHSA-26w7-cxv4-gfx2
- https://github.com/withastro/astro/commit/ecb4082131490b4fe9a56aa44fda84b54ef8967b
- https://github.com/withastro/astro/releases/tag/astro@7.2.8
