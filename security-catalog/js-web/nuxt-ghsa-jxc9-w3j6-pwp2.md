---
id: GHSA-jxc9-w3j6-pwp2
project: Nuxt
category: js-web
published: 2026-11-24
severity: medium
cvss: 6.5 (CVSS v3)
affected: "@nuxt/nitro-server >= 4.2.0, < 4.7.0; @nuxt/nitro-server >= 3.20.0, < 4.0.0; nuxt >= 4.0.0, < 4.2.0; nuxt >= 3.0.0, < 3.20.0"
fixed: "@nuxt/nitro-server 4.7.0; @nuxt/nitro-server unknown; nuxt 4.7.0; nuxt unknown"
class: auth bypass
relevance: high
summary: "Nuxt route rules for a page are not applied to its `_payload.json`, so redirects, proxies, headers and cache exclusions can be bypassed"
---

# GHSA-jxc9-w3j6-pwp2: Nuxt route rules for a page are not applied to its `_payload.json`, so redirects, proxies, headers and cache exclusions can be bypassed

## What happened
Route rules set for a page's own path are not applied to the page's payload URL ( /_payload.json). When a catch-all rule caches pages, that URL falls back to the catch-all rule and renders the page anyway. This skips the page's redirect, proxy, headers, ssr: false and cache exclusion rules, and returns the data the page fetched during server rendering as cacheable JSON.

## Relevance to nauth
nauth does not strip framework-internal request headers (only hop-by-hop, `Authorization`, `Nauth-Jwt-Assertion`, `traceparent`/`tracestate`, forwarding headers and its own cookies, see src/headers.rs `to_upstream`), so a header-based trigger passes through it unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/nuxt/nuxt/security/advisories/GHSA-jxc9-w3j6-pwp2
- https://github.com/advisories/GHSA-jxc9-w3j6-pwp2
