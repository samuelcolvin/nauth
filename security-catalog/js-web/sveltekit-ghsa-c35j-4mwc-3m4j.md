---
id: GHSA-c35j-4mwc-3m4j
project: SvelteKit
category: js-web
published: 2026-11-25
severity: medium
cvss: unknown
affected: "@sveltejs/kit >= 2.47.3, <= 3.4.0"
fixed: "@sveltejs/kit 3.4.1"
class: DoS
relevance: low
summary: "Repeated issue processing in remote form SSR can cause denial of service (experimental only)"
---

# GHSA-c35j-4mwc-3m4j: Repeated issue processing in remote form SSR can cause denial of service (experimental only)

## What happened
Versions of @sveltejs/kit from 2.47.3 through 3.4.0 can repeatedly process the same validation issues while server-side rendering a remote form. An unauthenticated request to an affected public form can consume significant CPU and block the server event loop, resulting in denial of service. Only applications that enable experimental.remoteFunctions, use a remote form, and server-side render variable-length submitted fields with the field API are affected.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-c35j-4mwc-3m4j
- https://github.com/advisories/GHSA-c35j-4mwc-3m4j
