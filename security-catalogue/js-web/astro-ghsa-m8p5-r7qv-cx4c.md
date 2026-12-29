---
id: GHSA-m8p5-r7qv-cx4c
project: Astro
category: js-web
published: 2026-10-12
severity: medium
cvss: unknown
affected: "@astrojs/node <= 11.1.6"
fixed: "@astrojs/node 11.1.7"
class: SSRF
relevance: low
summary: "Full-read SSRF in the default `/_image` endpoint via the same Host header"
---

# GHSA-m8p5-r7qv-cx4c: Full-read SSRF in the default `/_image` endpoint via the same Host header

## What happened
Every absolute URL an application builds from Astro.url (the documented way to do it) points at an attacker-chosen host. Standard consequences: password-reset / email-confirmation link poisoning, poisoned canonical and og: tags, and cache poisoning where a shared cache keys on path but not Host. The failure is silent — allowedDomains gives operators the impression the value is validated.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/withastro/astro/security/advisories/GHSA-m8p5-r7qv-cx4c
- https://github.com/advisories/GHSA-m8p5-r7qv-cx4c
