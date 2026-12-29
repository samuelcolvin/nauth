---
id: GHSA-5jgj-4vhf-8v76
project: Clerk SDKs
category: identity
published: 2026-11-18
severity: high
cvss: 8.7 (CVSS v3)
affected: "@clerk/astro >= 3.0.0, < 4.1.26; @clerk/astro < 2.17.18"
fixed: "@clerk/astro 4.1.26; @clerk/astro 2.17.18"
class: XSS
relevance: low
summary: "@clerk/astro XSS through script insertion in attribute values (SDK-169)"
---

# GHSA-5jgj-4vhf-8v76: @clerk/astro XSS through script insertion in attribute values (SDK-169)

## What happened
clerkMiddleware() in @clerk/astro adds Clerk's scripts to every server-rendered HTML page. It searches each streamed chunk of the response for the bytes and inserts the scripts before every match, not only before the page's real closing head tag. The application does not need to do anything unusual. Rendering a value with value={...} or content={...} in an .astro template is enough.

## Relevance to nauth
This is an output-encoding bug in the app; a proxy like nauth neither causes nor prevents it, although it limits who can reach non-public pages to signed-in users.

## References
- https://github.com/clerk/javascript/security/advisories/GHSA-5jgj-4vhf-8v76
- https://github.com/advisories/GHSA-5jgj-4vhf-8v76
