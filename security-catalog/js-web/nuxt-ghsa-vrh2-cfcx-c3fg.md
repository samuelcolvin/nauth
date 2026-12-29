---
id: GHSA-vrh2-cfcx-c3fg
project: Nuxt
category: js-web
published: 2026-11-24
severity: medium
cvss: 6.5 (CVSS v3)
affected: nuxt >= 4.0.0, < 4.7.0; nuxt >= 3.0.0, < 4.0.0; @nuxt/nitro-server >= 4.2.0, < 4.7.0; @nuxt/nitro-server >= 3.20.0, < 4.0.0; @nuxt/vite-server >= 4.6.0, < 4.7.0
fixed: nuxt 4.7.0; nuxt unknown; @nuxt/nitro-server 4.7.0; @nuxt/nitro-server unknown; @nuxt/vite-server 4.7.0
class: header / response injection
relevance: low
summary: "Incomplete fix for GHSA-f3x9-2chm-73c8: a repeated or leading encoded slash in the request path bypasses route rules on catch-all page routes"
---

# GHSA-vrh2-cfcx-c3fg: Incomplete fix for GHSA-f3x9-2chm-73c8: a repeated or leading encoded slash in the request path bypasses route rules on catch-all page routes

## What happened
Nuxt matches route rules against the request path with repeated slashes left as they are, while the page router still resolves such a path to a catch-all page route. A request that doubles a slash (//admin/secret, /docs//internal/guide) or spells one as a leading %2F (/%2Fadmin/secret) can therefore render a page through a catch-all route without the route rules configured for the path it resolves to. The fix for GHSA-f3x9-2chm-73c8 covered an encoded slash between two segments but not these forms.

## Relevance to nauth
nauth streams responses such as SSE through unchanged; it neither adds nor removes this injection risk, which lives in how the app builds event fields.

## References
- https://github.com/nuxt/nuxt/security/advisories/GHSA-vrh2-cfcx-c3fg
- https://github.com/advisories/GHSA-vrh2-cfcx-c3fg
