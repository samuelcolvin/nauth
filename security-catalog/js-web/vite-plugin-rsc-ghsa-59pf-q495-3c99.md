---
id: GHSA-59pf-q495-3c99
project: Vite RSC plugin (@vitejs/plugin-rsc)
category: js-web
published: 2026-10-15
severity: critical
cvss: 9.5 (CVSS v4)
affected: "@vitejs/plugin-rsc <0.5.38"
fixed: "@vitejs/plugin-rsc 0.5.38"
class: RCE / code injection
relevance: low
summary: "Unauthenticated Remote Code Execution in React Server Components"
---

# GHSA-59pf-q495-3c99: Unauthenticated Remote Code Execution in React Server Components

## What happened
@vitejs/plugin-rsc vendors react-server-dom-webpack, which contained a vulnerability in versions prior to 19.3.0. See details in React repository's advisory https://github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3

## Relevance to nauth
nauth cannot filter request bodies, so a pre-auth RCE in the app is reduced to an authenticated one behind nauth (or stays pre-auth on the `open:` paths of `site.access`); patching the upstream remains essential.

## References
- https://github.com/vitejs/vite-plugin-react/security/advisories/GHSA-59pf-q495-3c99
- https://github.com/advisories/GHSA-59pf-q495-3c99
