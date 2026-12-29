---
id: GHSA-p965-6jxv-r66x
project: Svelte
category: js-web
published: 2026-11-25
severity: low
cvss: unknown
affected: svelte <= 5.59.1
fixed: svelte 5.59.2
class: XSS
relevance: medium
summary: "Cross-site scripting via spread attributes in the Svelte client runtime"
---

# GHSA-p965-6jxv-r66x: Cross-site scripting via spread attributes in the Svelte client runtime

## What happened
When using spread syntax to render attributes from untrusted data, event handler properties whose names use non-lowercase casing are written to the element as attributes by the client runtime when the component mounts or hydrates. If an application spreads user-controlled or external data as element attributes, an attacker who can control the keys of that data can inject event handlers that execute in victims' browsers. Server-rendered HTML is not affected; the handler is added in the browser. This is similar to but different from CVE-2026-27121 and CVE-2026-42599.

## Relevance to nauth
This is an output-encoding bug in the app; a proxy like nauth neither causes nor prevents it, although it limits who can reach non-public pages to signed-in users.

## References
- https://github.com/sveltejs/svelte/security/advisories/GHSA-p965-6jxv-r66x
- https://github.com/advisories/GHSA-p965-6jxv-r66x
