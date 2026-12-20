---
id: GHSA-c335-jqf9-8wmc
project: Astro
category: js-web
published: 2026-12-02
severity: medium
cvss: 6.1 (CVSS v3)
affected: astro <= 7.4.13; @astrojs/internal-helpers <= 0.13.2
fixed: astro 7.4.14; @astrojs/internal-helpers 0.13.3
class: XSS
relevance: low
summary: "Reflected XSS via data URIs with an allow-listed host in the image endpoint"
---

# GHSA-c335-jqf9-8wmc: Reflected XSS via data URIs with an allow-listed host in the image endpoint

## What happened
Astro's /_image endpoint only loads remote images whose URL is allowed by image.domains or image.remotePatterns. Data URIs are meant to be allowed only by an explicit remotePatterns: [{ protocol: 'data' }] entry. That check could be bypassed by writing the data URI with a host: data is not a special URL scheme, so the URL parser reads cdn.example.com as the hostname of data://cdn.example.com/, . Any image.domains entry for that host, and any remotePatterns entry without a protocol that matched it, therefore allowed the data URI.

## Relevance to nauth
This is an output-encoding bug in the app; a proxy like nauth neither causes nor prevents it, although it limits who can reach non-public pages to signed-in users.

## References
- https://github.com/withastro/astro/security/advisories/GHSA-c335-jqf9-8wmc
- https://github.com/advisories/GHSA-c335-jqf9-8wmc
