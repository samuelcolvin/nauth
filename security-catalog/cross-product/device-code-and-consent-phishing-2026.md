---
id: evil-tokens-device-code-phishing, ghostaction, fbi-psa-i-090126
project: OAuth device-code and consent phishing campaigns (Microsoft Entra, GitHub, Google)
category: cross-product
published: 2026-04-06
severity: high
cvss: unknown
affected: OAuth providers supporting the device authorization grant or user consent to third-party apps; GitHub accounts; Microsoft 365 tenants
fixed: n/a (abuse of legitimate flows)
class: OAuth phishing (device code / illicit consent)
relevance: low
summary: "2026 phishing-as-a-service kits (EvilTokens) and campaigns (GhostAction) harvested tokens via real device-code and consent screens, bypassing passwords and MFA"
---

# Device-code and consent phishing campaigns in 2026

## What happened
Microsoft (2026-04-06) described a large EvilTokens phishing-as-a-service campaign that requested a fresh device code only when the victim clicked, copied it to the clipboard and sent the victim to the real Microsoft device login page, then polled for tokens, bypassing passwords and MFA. In October 2026 the GhostAction campaign used a reverse-proxy GitHub login kit whose injected script started and approved a GitHub OAuth device flow for repo and workflow scopes, then planted malicious workflows; The Hacker News later reported 1,230 affected repositories. Microsoft (2026-11-17) showed in a lab that device-code phishing against GitHub Copilot CLI could steer agent sessions and read private repositories. The FBI's PSA I-090126 (2026-09-01) warned of consent phishing where victims approve a malicious app on the genuine Google or Microsoft consent screen, and noted a password change does not revoke the grant.

## Relevance to nauth
nauth does not implement the device authorization grant (no device endpoint in oauth.rs), which removes the main vector; keep it that way or gate it carefully if MCP CLI clients ask for it. Consent phishing applies directly: any DCR client can present a convincing `client_name` on nauth's consent page, and nauth-issued refresh tokens survive a Google/GitHub password change. Make sure users can see and revoke OAuth grants per client, that disabling a user in nauth revokes their OAuth tokens, and that the consent page emphasises the redirect host over the self-declared name.

## References
- https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/
- https://www.microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents/
- https://thehackernews.com/2026/10/ghostaction-attackers-plant-credential.html
- https://www.helpnetsecurity.com/2026/09/02/oauth-consent-phishing-fbi-warning/
- https://thehackernews.com/2026/03/device-code-phishing-hits-340-microsoft.html
