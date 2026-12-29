---
id: GHSA-49jc-gq6m-2p59
project: Elysia
category: js-web
published: 2026-11-24
severity: critical
cvss: unknown
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: RCE / code injection
relevance: low
summary: "Route `path` injected unescaped into `new Function()`-compiled source (RCE + DoS), sibling gap to GHSA-gmm9-qwx3-2m3h"
---

# GHSA-49jc-gq6m-2p59: Route `path` injected unescaped into `new Function()`-compiled source (RCE + DoS), sibling gap to GHSA-gmm9-qwx3-2m3h

## What happened
Elysia compiles each route into a JS source string via new Function(). GHSA-gmm9-qwx3-2m3h patched this for schema default key/value, but two separate sites in src/compose.ts still embed the route's own path string unescaped: A template literal ( c.route=\${path}\ , line ~901, emitted when a handler reads route from context or tracing is on) A switch-case label (case'${path}':, line ~2428, used for every static route).

## Relevance to nauth
nauth cannot filter request bodies, so a pre-auth RCE in the app is reduced to an authenticated one behind nauth (or stays pre-auth on the `open:` paths of `site.access`); patching the upstream remains essential.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-49jc-gq6m-2p59
- https://github.com/advisories/GHSA-49jc-gq6m-2p59
