---
id: GHSA-v457-wxvj-p9w9
project: Vite RSC plugin (@vitejs/plugin-rsc)
category: js-web
published: 2026-04-10
severity: high
cvss: 7.5 (CVSS v3)
affected: "@vitejs/plugin-rsc <= 0.5.22"
fixed: "@vitejs/plugin-rsc 0.5.23"
class: DoS
relevance: low
summary: "@vitejs/plugin-rsc has a Denial of Service with React Server Components"
---

# GHSA-v457-wxvj-p9w9: @vitejs/plugin-rsc has a Denial of Service with React Server Components

## What happened
@vitejs/plugin-rsc vendors react-server-dom-webpack, which contained a vulnerability in versions prior to 19.2.4. See details in React repository's advisory https://github.com/facebook/react/security/advisories/GHSA-479c-33wc-g2pg

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/advisories/GHSA-v457-wxvj-p9w9
- https://github.com/vitejs/vite-plugin-react/security/advisories/GHSA-v457-wxvj-p9w9
