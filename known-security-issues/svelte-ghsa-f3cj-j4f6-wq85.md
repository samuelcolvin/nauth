---
id: GHSA-f3cj-j4f6-wq85
project: Svelte
category: js-web
published: 2026-05-14
severity: medium
cvss: 5.3 (CVSS v4)
affected: svelte >= 5.46.0, <= 5.55.6
fixed: svelte 5.55.7
class: XSS
relevance: low
summary: "Svelte: SSR XSS via Insecure Promise Serialization in hydratable"
---

# GHSA-f3cj-j4f6-wq85: Svelte: SSR XSS via Insecure Promise Serialization in hydratable

## What happened
Contents of hydratable promises were not properly stringified, potentially leading to an XSS exploit. You are vulnerable if all of the following is true: you are using hydratable (an experimental feature at the time of this report) you are passing attacker-controlled input such that a synchronous value is hydrated, then a promise value, e.g. hydratable('someKey', () => [synchronousValue, promiseValue])

## Relevance to nauth
This is an output-encoding bug in the app; a proxy like nauth neither causes nor prevents it, although it limits who can reach non-public pages to signed-in users.

## References
- https://github.com/advisories/GHSA-f3cj-j4f6-wq85
- https://github.com/sveltejs/svelte/security/advisories/GHSA-f3cj-j4f6-wq85
- https://github.com/sveltejs/svelte/commit/a16ebc67bbcf8f708360195687e1b2719463e1a4
- http://github.com/sveltejs/svelte/releases/tag/svelte%405.55.7
