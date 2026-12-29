---
id: GHSA-gw32-9rmw-qwww
project: Svelte
category: js-web
published: 2026-01-16
severity: high
cvss: 8.4 (CVSS v4)
affected: svelte >= 3.0.0, < 3.59.2
fixed: svelte 3.59.2
class: XSS
relevance: low
summary: "svelte is vulnerable to XSS with textarea bind:value"
---

# GHSA-gw32-9rmw-qwww: svelte is vulnerable to XSS with textarea bind:value

## What happened
A server-side rendered with two-way bound value does not have its value correctly escaped in the rendered HTML.

## Relevance to nauth
This is an output-encoding bug in the app; a proxy like nauth neither causes nor prevents it, although it limits who can reach non-public pages to signed-in users.

## References
- https://github.com/advisories/GHSA-gw32-9rmw-qwww
- https://github.com/sveltejs/svelte/security/advisories/GHSA-gw32-9rmw-qwww
- https://github.com/sveltejs/svelte/commit/a31dec5eb30978cff7ff4d77f4bf316841f711bc
