---
id: okta-sso-vishing-campaign-january-2026
project: Okta (customer SSO accounts)
category: commercial
published: 2026-01-23
severity: unknown
cvss: unknown
affected: Okta customer accounts targeted by voice phishing
fixed: n/a (social engineering)
class: MFA phishing / social engineering
relevance: low
exploited: "yes"
summary: "ShinyHunters claimed it voice-phished Okta single sign-on codes to get into Crunchbase and Betterment."
---

# okta-sso-vishing-campaign-january-2026: Voice-phishing of Okta SSO codes used to breach customers

## What happened
In January 2026 ShinyHunters claimed responsibility for a voice-phishing campaign in which callers talked employees into giving up Okta SSO codes, and leaked data it said came from Crunchbase and Betterment. Okta had warned customers about phishing kits that defeat push and code-based MFA. This was an attack on users, not a flaw in Okta's software.

## Relevance to nauth
nauth delegates MFA to Google/GitHub, so the risk is accepting a weaker path: check there is no alternate sign-in route (local password, legacy token, link) that skips the provider when a policy expects it.

## References
- https://www.theregister.com/2026/01/23/shinyhunters_claims_okta_customer_breaches/
