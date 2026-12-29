---
id: GHSA-w7f3-43qv-6mx9
project: Hono
category: js-web
published: 2026-12-14
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono >= 4.5.0, < 4.13.27
fixed: hono 4.13.27
class: auth bypass
relevance: high
summary: "TrieRouter matches an empty segment at a wildcard in the middle of a path, leading to middleware bypass in `except()`"
---

# GHSA-w7f3-43qv-6mx9: TrieRouter matches an empty segment at a wildcard in the middle of a path, leading to middleware bypass in `except()`

## What happened
TrieRouter let a standalone wildcard in the middle of a path match an empty path segment, while RegExpRouter did not. As a result, except() in hono/combine could skip a middleware for a path that the default router handed to a wider route.

## Relevance to nauth
nauth refuses, with a 400, paths that contain encoded slashes, dots or backslashes, raw backslashes, control characters, empty segments (`//`) or `.`/`..` segments, and it never rewrites a path (src/path.rs), so most path-confusion payloads of this kind never reach the upstream. It does not normalize case or Unicode, and it forwards a `;` path parameter unchanged unless it follows a dot segment (`..;` is refused), so variants that rely on those still pass through to the app. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-w7f3-43qv-6mx9
- https://github.com/advisories/GHSA-w7f3-43qv-6mx9
