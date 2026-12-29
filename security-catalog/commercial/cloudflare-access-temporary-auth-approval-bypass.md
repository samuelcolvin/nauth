---
id: cloudflare-access-temporary-auth-approval-bypass
project: Cloudflare Access (Temporary Auth approvals)
category: commercial
published: 2026-04-06
severity: unknown
cvss: unknown
affected: unknown
fixed: Fixed by Cloudflare after HackerOne reports (date unknown)
class: self-XSS + cookie tossing + CSRF chain
relevance: high
exploited: "no"
summary: "A researcher chained a self-XSS in the SAML ACS setup, cookie tossing and a predictable anti-CSRF token to approve Cloudflare Access temporary-auth requests with one click."
---

# cloudflare-access-temporary-auth-approval-bypass: Single-click approval of Access requests via chained low-impact bugs

## What happened
Cloudflare Access Temporary Auth lets an approver grant time-limited access to an application. The researcher found that the SAML application ACS URL accepted javascript: URIs (self-XSS on an attacker-owned cloudflareaccess.com subdomain), that cookies could be tossed across sibling subdomains, and that the anti-CSRF token on the approval action was predictable. Combined, an approver who clicked one link approved the attacker's access request. After the first fix, a second self-XSS in Browser Isolation allowed the chain to be replayed.

## Relevance to nauth
nauth uses __Host- cookies, which block cookie tossing from sibling subdomains; check every nauth cookie keeps the __Host- prefix and Path=/. Check that state-changing endpoints (admin API, consent, logout) need an unguessable CSRF token or a non-cookie credential, and that no URL stored from configuration or user input can be rendered as a javascript: link in src/pages.rs.

## References
- https://kazama.in/self-xss-to-cloudflare-single-click-approvals/
