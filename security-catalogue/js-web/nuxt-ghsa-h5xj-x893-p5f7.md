---
id: GHSA-h5xj-x893-p5f7
project: Nuxt
category: js-web
published: 2026-11-24
severity: low
cvss: 3.7 (CVSS v3)
affected: "@nuxt/vite-builder >= 4.0.0, < 4.7.0; @nuxt/vite-builder >= 3.0.0, < 4.0.0"
fixed: "@nuxt/vite-builder 4.7.0; @nuxt/vite-builder unknown"
class: information disclosure
relevance: low
summary: "Nuxt dev server exposes private runtime config through earlier Nitro build output"
---

# GHSA-h5xj-x893-p5f7: Nuxt dev server exposes private runtime config through earlier Nitro build output

## What happened
The Vite dev server started by nuxt dev serves the server bundles left behind by an earlier nuxt build or nuxt generate. Nitro inlines the resolved runtimeConfig into those bundles, so private runtime config values resolved at build time can be read by anyone with HTTP access to an exposed dev server. This is an incomplete fix for GHSA-648h-gw55-m2g7, which covered the Nitro development bundle but not production build output in the same project.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/nuxt/nuxt/security/advisories/GHSA-h5xj-x893-p5f7
- https://github.com/advisories/GHSA-h5xj-x893-p5f7
