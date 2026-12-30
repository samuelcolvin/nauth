---
id: GHSA-pqxc-r4h5-jc95
project: Nitro (Nuxt server)
category: js-web
published: 2026-11-02
severity: medium
cvss: 6.1 (CVSS v3)
affected: nitropack >= 2.9.0, < 2.13.6
fixed: nitropack 2.13.6
class: open redirect
relevance: medium
summary: "Open redirect via backslash and control characters in wildcard `redirect` route rules"
---

# GHSA-pqxc-r4h5-jc95: Open redirect via backslash and control characters in wildcard `redirect` route rules

## What happened
A wildcard redirect route rule whose target is / copies the rest of the request path into the Location header. The 2.13.4 fix for GHSA-9phm-9p8f-hw5m collapses only a leading //, and only when the rule has no strip base. A remainder that starts with a backslash (raw or %5C) or with a tab followed by a slash (%09/) is emitted unchanged. Browsers treat \ as / in special-scheme URLs and strip tab, LF and CR, so /\evil.example and / /evil.example resolve to //evil.example, a cross-origin redirect.

## Relevance to nauth
nauth has the same concern in its own post-sign-in redirect, which `safe_next` in src/gateway/login.rs limits to local paths (tested against protocol-relative and backslash forms); for the app itself, nauth neither causes nor prevents this bug.

## References
- https://github.com/nitrojs/nitro/security/advisories/GHSA-pqxc-r4h5-jc95
- https://github.com/advisories/GHSA-pqxc-r4h5-jc95
