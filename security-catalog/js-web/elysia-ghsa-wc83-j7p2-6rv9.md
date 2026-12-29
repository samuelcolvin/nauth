---
id: GHSA-wc83-j7p2-6rv9
project: Elysia
category: js-web
published: 2026-11-24
severity: high
cvss: 8.2 (CVSS v3)
affected: elysia >= 1.4.22, <= 1.4.30
fixed: elysia 1.4.31
class: auth bypass
relevance: high
summary: "Hooks are skipped for a route registered with `mount()` when `aot` is false, so an `onBeforeHandle` guard does not run"
---

# GHSA-wc83-j7p2-6rv9: Hooks are skipped for a route registered with `mount()` when `aot` is false, so an `onBeforeHandle` guard does not run

## What happened
mount() registers a catch-all route. When aot is false, that route is answered by an early return in src/dynamic-handle.ts that sits before every hook: So onBeforeHandle, derive, resolve, onTransform and onAfterHandle never run for a mounted route. The same app's own routes are unaffected and keep all of them. Under the default aot: true the app is compiled by compose.ts, which has no mount branch at all, and the hooks run normally.

## Relevance to nauth
The trigger is an ordinary-looking request that nauth's path checks (src/path.rs) accept and forward unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user. nauth's own equivalent is the `open:` entries of `site.access` (src/access.rs): `open:/docs/*` matches only at a segment boundary, while `open:/docs*` matches every path that starts with that text, `/docs-private` included.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-wc83-j7p2-6rv9
- https://github.com/advisories/GHSA-wc83-j7p2-6rv9
