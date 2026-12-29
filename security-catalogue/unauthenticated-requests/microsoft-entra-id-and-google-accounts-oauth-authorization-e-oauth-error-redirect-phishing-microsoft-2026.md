---
id: oauth-error-redirect-phishing-microsoft-2026
project: Microsoft Entra ID and Google accounts (OAuth authorization endpoints)
category: unauthenticated-requests
published: 2026-03-02
severity: unknown
cvss: unknown
affected: OAuth authorization endpoints of Entra ID and Google, by design
fixed: not applicable; reported as abuse of standard behaviour
class: other redirect
relevance: low
summary: "Campaigns use sign-in links with prompt=none or an invalid scope so the identity provider redirects with an error to the attacker's page."
---

# Microsoft research: phishing campaigns use prompt=none and invalid scopes to force OAuth error redirects to attacker pages

## What happened
Microsoft Defender researchers describe campaigns that send links to the real authorization endpoints of Entra ID and Google for applications the attacker registered. The links request silent authentication or an invalid scope, so the provider returns an error by redirecting to the application's redirect URI, which is a phishing or malware page. No token is stolen at this step. The state parameter is reused to carry the victim's email address, in plain text, hex or Base64, to pre-fill the phishing page.

Mechanism: https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=<app>&response_type=code&scope=<invalid>&prompt=none&state=<victim email>.

## Relevance to nauth
nauth issues three kinds of redirect: to the login page, to `next` after sign-in, and to a registered OAuth redirect URI. Each target comes from the configuration, from `login::safe_next` or from the client's record. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23. The fault here is specific to the product named.

## References
- https://www.microsoft.com/en-us/security/blog/2026/03/02/oauth-redirection-abuse-enables-phishing-malware-delivery/
