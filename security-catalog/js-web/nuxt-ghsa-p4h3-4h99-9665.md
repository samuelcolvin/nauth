---
id: GHSA-p4h3-4h99-9665
project: Nuxt
category: js-web
published: 2026-11-02
severity: low
cvss: 3.1 (CVSS v3)
affected: "@nuxt/vite-server >= 4.6.0, < 4.6.4"
fixed: "@nuxt/vite-server 4.6.4"
class: open redirect
relevance: low
summary: "Nuxt Vite server builder wildcard `redirect` route rules can redirect to another origin"
---

# GHSA-p4h3-4h99-9665: Nuxt Vite server builder wildcard `redirect` route rules can redirect to another origin

## What happened
Under the experimental Vite server builder (@nuxt/vite-server), a wildcard redirect route rule whose target starts with or / could redirect to another origin. A request path continuing with an extra / or \ after the rule's prefix (or a path that normalizes to one, such as /old/x/..//evil.example) produced a protocol-relative Location header.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/nuxt/nuxt/security/advisories/GHSA-p4h3-4h99-9665
- https://github.com/advisories/GHSA-p4h3-4h99-9665
