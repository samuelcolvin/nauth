---
id: CVE-2026-4296, microsoft-oauth-redirection-abuse-2026
project: "OAuth redirect_uri validation and redirect abuse: GitHub Enterprise Server; Entra ID / Google error-redirect phishing"
category: cross-product
published: 2026-03-02
severity: high
cvss: 7.5 (CVE-2026-4296); unknown (redirection abuse)
affected: GitHub Enterprise Server before 3.21 (fixed 3.20.1, 3.19.5, 3.18.8, 3.17.14, 3.16.17, 3.15.21, 3.14.26); OAuth providers returning errors to registered redirect URIs
fixed: GHES 3.20.1, 3.19.5, 3.18.8, 3.17.14, 3.16.17, 3.15.21, 3.14.26
class: Redirect URI validation bypass / open redirect via OAuth errors
relevance: medium
summary: "A bad regex let GHES OAuth codes go to attacker domains; Microsoft documented phishing that uses prompt=none and invalid scopes to make IdPs redirect victims to attacker-registered URIs"
---

# Redirect URI validation bypass and OAuth error-redirect abuse

## What happened
GitHub Enterprise Server's OAuth redirect URI validation used an incorrect regular expression, so a crafted authorization link for a first-party app sent the authorization code to an attacker domain, giving access with that app's scopes (CVE-2026-4296, 2026-04-21). Microsoft's Defender team (2026-03-02) documented phishing campaigns abusing OAuth error handling on Entra ID and Google: lures contain authorization URLs for attacker-registered apps with `prompt=none` and an invalid scope, so the provider immediately redirects the victim, from a trusted domain, to the attacker's redirect URI with `error=interaction_required`, which then serves phishing kits or malware; error responses also leak whether the account exists.

## Relevance to nauth
nauth's authorize endpoint (oauth.rs) compares the requested redirect_uri to the client's registered list and shows an error page rather than redirecting when it does not match ("asked to be sent somewhere it did not register"); keep tests that comparison is exact string match with no regex, prefix or normalization. The Microsoft pattern applies to nauth too: any DCR client can register an arbitrary https redirect URI and then use nauth's error redirects (oauth.rs `redirect_error` adds `iss`) to bounce users from the trusted site domain to an attacker page. Consider showing an interstitial or an error page, instead of redirecting, for errors that happen before the user has interacted (unknown scope, bad `resource`), as RFC 9700 suggests for untrusted redirect URIs.

## References
- https://www.cve.org/CVERecord?id=CVE-2026-4296
- https://docs.github.com/en/enterprise-server@3.19/admin/release-notes#3.19.5
- https://www.microsoft.com/en-us/security/blog/2026/03/02/oauth-redirection-abuse-enables-phishing-malware-delivery/
