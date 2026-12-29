---
id: GHSA-j9gf-vw2f-9hrw
project: Appsmith
category: unauthenticated-requests
published: 2026-06-12
severity: high
cvss: 8.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N
affected: com.appsmith:server < 2.0
fixed: "2.0"
class: host header poisoned link
relevance: low
summary: "Reset and email verification links take their base URL from the Origin header unless APPSMITH_BASE_URL is configured."
---

# GHSA-j9gf-vw2f-9hrw: Appsmith: password reset and verification links use the request Origin header when APPSMITH_BASE_URL is unset

## What happened
The unauthenticated forgot-password and resend-verification endpoints copy the Origin header of the request into the base URL of the link they mail. The value is only compared with a trusted base URL when APPSMITH_BASE_URL is set. On a deployment without it, an attacker can have a token-bearing link with their own host mailed to a victim.

Mechanism: POST /forgotPassword with Origin: https://attacker.example while APPSMITH_BASE_URL is unset.

## Relevance to nauth
nauth sends no email and builds every absolute URL, the OAuth metadata and the challenge among them, from `site.url` in the configuration. A request whose `Host` is another name gets a 400. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23.

## References
- https://github.com/appsmithorg/appsmith/security/advisories/GHSA-j9gf-vw2f-9hrw
- https://github.com/appsmithorg/appsmith/releases/tag/v2.0
- https://github.com/advisories/GHSA-j9gf-vw2f-9hrw
