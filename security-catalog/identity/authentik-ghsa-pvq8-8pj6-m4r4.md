---
id: GHSA-pvq8-8pj6-m4r4
project: authentik
category: identity
published: 2026-11-25
severity: high
cvss: 8.1
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: XSS
relevance: low
summary: "Clicking a link in an authentik notification executed script embedded in the link, e.g. a javascript: URL."
---

# GHSA-pvq8-8pj6-m4r4: Cross-site scripting via notification links

## What happened
Local notifications could contain links that ran scripts when clicked. Anyone allowed to create events (by default superusers and outposts) could trigger a notification whose link executed JavaScript in the clicking user session.

## Relevance to nauth
nauth has no notification UI. The related check is that any URL nauth places into its pages (the post-login next value via src/gateway/login.rs safe_next, the client redirect host on the consent page in src/gateway/oauth.rs) cannot be a javascript: URL; safe_next allows only local paths and redirect_uri_ok rejects javascript and data schemes.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-pvq8-8pj6-m4r4
