---
id: GHSA-h6r2-rmf2-rm62
project: SvelteKit
category: js-web
published: 2026-11-25
severity: high
cvss: 8.2 (CVSS v4)
affected: "@sveltejs/adapter-node >= 6.0.0-next.12, <= 6.0.5"
fixed: "@sveltejs/adapter-node 6.0.6"
class: DoS
relevance: low
summary: "`@sveltejs/adapter-node` crashes when redirecting to certain prerendered pages"
---

# GHSA-h6r2-rmf2-rm62: `@sveltejs/adapter-node` crashes when redirecting to certain prerendered pages

## What happened
In affected versions, @sveltejs/adapter-node can produce an invalid Location header when redirecting a request to the canonical trailing-slash form of a prerendered page whose path contains characters outside the Latin-1 range (for example, localized slugs or route names). Node.js rejects the header with an uncaught exception, which crashes the server and denies service to any other requests routed to it. Apps are affected if they use @sveltejs/adapter-node and have at least one prerendered page with such a character in its path. Apps without prerendered pages, or whose prerendered paths only contain ASCII or Latin-1 characters, are not affected.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-h6r2-rmf2-rm62
- https://github.com/advisories/GHSA-h6r2-rmf2-rm62
