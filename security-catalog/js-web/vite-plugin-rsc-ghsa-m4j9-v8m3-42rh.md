---
id: GHSA-m4j9-v8m3-42rh
project: Vite RSC plugin (@vitejs/plugin-rsc)
category: js-web
published: 2026-11-30
severity: medium
cvss: 6.3 (CVSS v4)
affected: "@vitejs/plugin-rsc 0.5.39"
fixed: "@vitejs/plugin-rsc 0.5.40"
class: other
relevance: low
summary: "Dev server serves the server-only `virtual:vite-rsc/encryption-key` module to the client environment"
---

# GHSA-m4j9-v8m3-42rh: Dev server serves the server-only `virtual:vite-rsc/encryption-key` module to the client environment

## What happened
The encryption key module (virtual:vite-rsc/encryption-key) is meant only for the server environment, but it loads in every environment. In dev, the client environment is served over HTTP, so the dev server returns the module at /@id/x00virtual:vite-rsc/encryption-key. The response contains the encryption key, or the defineEncryptionKey expression when that option is set. Production builds don't include the module in client output.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/vitejs/vite-plugin-react/security/advisories/GHSA-m4j9-v8m3-42rh
- https://github.com/advisories/GHSA-m4j9-v8m3-42rh
