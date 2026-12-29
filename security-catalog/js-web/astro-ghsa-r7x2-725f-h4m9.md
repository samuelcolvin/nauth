---
id: GHSA-r7x2-725f-h4m9
project: Astro
category: js-web
published: 2026-12-02
severity: medium
cvss: 6.1 (CVSS v3)
affected: astro <= 7.4.13; @astrojs/runtime <= 0.1.2
fixed: astro 7.4.14; @astrojs/runtime 0.1.3
class: XSS
relevance: low
summary: "XSS via unescaped object values in JSX and MDX elements"
---

# GHSA-r7x2-725f-h4m9: XSS via unescaped object values in JSX and MDX elements

## What happened
Astro escapes dynamic values in templates before rendering them as HTML, but only when the value was a string. Other values that turn into text, such as an Error, a String object, a Node.js Buffer, or any object with a custom toString(), were converted to a string and rendered without escaping. This affected .astro templates, JSX and MDX. In JSX and MDX it also affected set:text, which is documented to escape its value.

## Relevance to nauth
This is an output-encoding bug in the app; a proxy like nauth neither causes nor prevents it, although it limits who can reach non-public pages to signed-in users.

## References
- https://github.com/withastro/astro/security/advisories/GHSA-r7x2-725f-h4m9
- https://github.com/advisories/GHSA-r7x2-725f-h4m9
