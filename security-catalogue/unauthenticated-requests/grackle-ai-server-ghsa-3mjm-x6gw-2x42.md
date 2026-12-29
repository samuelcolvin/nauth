---
id: GHSA-3mjm-x6gw-2x42
project: "@grackle-ai/server"
category: unauthenticated-requests
published: 2026-03-25
severity: medium
cvss: 5.3 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N
affected: "@grackle-ai/server <= 0.70.3"
fixed: "0.70.4"
class: login page framing
relevance: medium
summary: "Every response sets only Content-Type, leaving no defence against framing or content sniffing."
---

# GHSA-3mjm-x6gw-2x42: Server sets no Content-Security-Policy, X-Frame-Options or nosniff

## What happened
All writeHead calls set only Content-Type. The advisory describes this as missing defence in depth against XSS, clickjacking and sniffing, with a small current attack surface.

Mechanism: Responses without X-Frame-Options, Content-Security-Policy or X-Content-Type-Options.

## Relevance to nauth
nauth's HTML pages, the login and consent pages among them, have `X-Frame-Options: DENY` and `frame-ancestors 'none'`, and the consent page and its form refuse a request the browser does not mark as a page load. On the `unauthorized-text` branch (pull request 36) at commit 4390f23 a request for a private path in an `<iframe>` with no credential gets the plain text 401 and not a redirect, since the login page could not be shown there. The 401 has no framing header and nothing to click. nauth adds no framing header to the application's pages.

## References
- https://github.com/advisories/GHSA-3mjm-x6gw-2x42
- https://github.com/nick-pape/grackle/security/advisories/GHSA-3mjm-x6gw-2x42
