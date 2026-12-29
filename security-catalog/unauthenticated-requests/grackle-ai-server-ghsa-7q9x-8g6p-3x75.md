---
id: GHSA-7q9x-8g6p-3x75
project: "@grackle-ai/server"
category: unauthenticated-requests
published: 2026-03-25
severity: low
cvss: 2.3 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N
affected: "@grackle-ai/server <= 0.70.0"
fixed: "0.70.1"
class: error response reflection
relevance: medium
summary: "renderPairingPage() writes the error parameter into HTML unescaped; current callers pass fixed strings."
---

# GHSA-7q9x-8g6p-3x75: Pairing page embeds its error string without escaping

## What happened
The pairing page function embeds its error parameter directly into HTML. All call sites pass hardcoded strings, so the advisory says it is not exploitable today, but any later dynamic value would become XSS.

Mechanism: The error parameter of renderPairingPage() written into HTML.

## Relevance to nauth
nauth's refusals reflect nothing from the request. The 401 body is `pages.unauthorized_message`, fixed by the operator; the 400 for a bad path or host is one of a fixed set of texts; both are `text/plain` with `nosniff`. Its HTML pages are rendered by minijinja with HTML escaping and sent with a CSP of `default-src 'none'`. Checked on a running nauth on the `unauthorized-text` branch (pull request 36) at commit 4390f23 with markup in the path, the query and `next`. The operator's text is sent as written, so it is the operator's to keep free of secrets.

## References
- https://github.com/advisories/GHSA-7q9x-8g6p-3x75
- https://github.com/nick-pape/grackle/security/advisories/GHSA-7q9x-8g6p-3x75
