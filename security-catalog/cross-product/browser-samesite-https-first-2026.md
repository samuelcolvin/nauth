---
id: CVE-2026-113796, chrome-https-first-bypass
project: "Browser-side protections nauth relies on: Electron SameSite/Sec-Fetch-Site initiator bug; Chrome HTTPS-First bypass"
category: cross-product
published: 2026-10-21
severity: medium
cvss: 4.2 (CVE-2026-113796); unknown (HTTPS-First bypass)
affected: Electron < 42.11.3, 43.x < 43.7.0, 44.x < 44.3.0, 45.0.0-alpha.1-alpha.5; Chrome (lab solved on Chrome 157)
fixed: Electron 42.11.3, 43.7.0, 44.3.0, 45.0.0-alpha.6; Chrome unknown
class: SameSite / fetch-metadata / HTTPS downgrade
relevance: medium
summary: "Electron sent SameSite=Strict cookies and wrong Sec-Fetch-Site on link-opened windows; a Chrome race let pages load http:// top-level without the HTTPS-First upgrade"
---

# Browser bugs affecting SameSite, Sec-Fetch-Site and HTTPS-First

## What happened
Electron treated windows opened from links as application-initiated, so the top-level request could be classified as same-site, SameSite=Strict cookies were sent and Sec-Fetch-Site did not reflect the initiating page (CVE-2026-113796, 2026-10-21). Separately, PortSwigger (Gareth Heyes, 2026-12-08) showed a Chrome race between HTTPS-First's interceptor and throttle: after one failed upgrade, a back navigation in another frame lets a main-frame navigation to the same http:// URL load over plain HTTP without upgrade or warning, reopening downgrade attacks and giving an HTTP-only origin a top-level context. No CVE was listed for the Chrome issue.

## Relevance to nauth
nauth decides redirect-vs-401 from `Sec-Fetch-Mode`/`Sec-Fetch-Dest` (auth.rs `is_navigation`) and decides same-origin POSTs (sign-out, consent Allow) from `Sec-Fetch-Site == same-origin` with Origin as fallback (login.rs `same_origin`). Requiring `same-origin` (not `same-site` or `none`) means the Electron misclassification to same-site would still be refused, which is worth a test. The HTTPS-First bypass matters only if a sibling HTTP origin exists; `__Host-` cookies require Secure, so an HTTP origin cannot read or set them, but HSTS on `site.url` (with includeSubDomains where possible) is the real defense and could be documented.

## References
- https://github.com/electron/electron/security/advisories/GHSA-2p8c-gr87-2676
- https://www.cve.org/CVERecord?id=CVE-2026-113796
- https://portswigger.net/research/racing-past-https-first
