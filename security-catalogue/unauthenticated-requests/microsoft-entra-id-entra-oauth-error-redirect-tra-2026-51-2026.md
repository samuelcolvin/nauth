---
id: entra-oauth-error-redirect-tra-2026-51-2026
project: Microsoft Entra ID
category: unauthenticated-requests
published: 2026-06-01
severity: low
cvss: unknown
affected: Microsoft Entra ID (login.microsoftonline.com)
fixed: not fixed; Microsoft rated it low severity
class: other redirect
relevance: low
summary: "An authorize link for the attacker's own app triggers an error and Entra redirects the victim to the app's registered redirect URI."
---

# Entra ID: one-click redirect to an attacker's registered redirect_uri through OAuth error handling (Tenable TRA-2026-51)

## What happened
The attacker registers an OAuth application in their own tenant with a redirect URI on their domain. An authorize link for that application on login.microsoftonline.com that requests a flow the application has disabled produces an error, and Entra ID delivers the error by redirecting to the registered URI. The link has no malformed parameter, so it looks legitimate to users and URL scanners. Tenable reported it in March 2026 and Microsoft assessed it as low severity and has not changed the behaviour.

Mechanism: https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id={app}&response_type=token&scope=User.Read (errors AADSTS700051, AADSTS700054, AADSTS9002331).

## Relevance to nauth
nauth issues three kinds of redirect: to the login page, to `next` after sign-in, and to a registered OAuth redirect URI. Each target comes from the configuration, from `login::safe_next` or from the client's record. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23. The fault here is specific to the product named.

## References
- https://www.tenable.com/security/research/tra-2026-51
- https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
- https://www.microsoft.com/en-us/security/blog/2026/03/02/oauth-redirection-abuse-enables-phishing-malware-delivery/
