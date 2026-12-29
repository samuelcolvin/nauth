---
id: GHSA-w94c-4vhp-22gx
project: Vite RSC plugin (@vitejs/plugin-rsc)
category: js-web
published: 2026-05-11
severity: high
cvss: 7.5 (CVSS v3)
affected: "@vitejs/plugin-rsc <= 0.5.25"
fixed: "@vitejs/plugin-rsc 0.5.26"
class: DoS
relevance: low
summary: "@vitejs/plugin-rsc has a Denial of Service Vulnerability in React Server Components"
---

# GHSA-w94c-4vhp-22gx: @vitejs/plugin-rsc has a Denial of Service Vulnerability in React Server Components

## What happened
@vitejs/plugin-rsc vendors react-server-dom-webpack, which contained a vulnerability in versions prior to 19.2.6. See details in React repository's advisory https://github.com/facebook/react/security/advisories/GHSA-rv78-f8rc-xrxh

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/advisories/GHSA-w94c-4vhp-22gx
- https://github.com/vercel/next.js/security/advisories/GHSA-8h8q-6873-q5fj
- https://github.com/vitejs/vite-plugin-react/security/advisories/GHSA-w94c-4vhp-22gx
- https://nvd.nist.gov/vuln/detail/CVE-2026-23870
