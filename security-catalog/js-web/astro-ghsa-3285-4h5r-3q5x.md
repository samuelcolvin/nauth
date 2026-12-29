---
id: GHSA-3285-4h5r-3q5x
project: Astro
category: js-web
published: 2026-12-02
severity: medium
cvss: 4.8 (CVSS v3)
affected: astro <= 7.4.13
fixed: astro 7.4.14
class: auth bypass
relevance: high
summary: "Authorization bypass in middleware via double-encoded action names"
---

# GHSA-3285-4h5r-3q5x: Authorization bypass in middleware via double-encoded action names

## What happened
Astro Actions let middleware inspect an incoming action with getActionContext(), including its action.name, so that some actions can be refused before they run. The name given to middleware was decoded one time fewer than the name Astro used to look up and run the action. A name that was percent-encoded a second time, such as %2561dmin.deleteUser, was shown to middleware as %61dmin.deleteUser but ran admin.deleteUser. For example, this middleware: refused POST /?_action=admin.deleteUser but let POST /?_action=%2561dmin.deleteUser through, and the admin.deleteUser action ran.

## Relevance to nauth
nauth refuses, with a 400, paths that contain encoded slashes, dots or backslashes, raw backslashes, control characters, empty segments (`//`) or `.`/`..` segments, and it never rewrites a path (src/path.rs), so most path-confusion payloads of this kind never reach the upstream. It does not normalize case or Unicode, and it forwards a `;` path parameter unchanged unless it follows a dot segment (`..;` is refused), so variants that rely on those still pass through to the app. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/withastro/astro/security/advisories/GHSA-3285-4h5r-3q5x
- https://github.com/advisories/GHSA-3285-4h5r-3q5x
