---
id: CVE-2026-22689, CVE-2026-27977, CVE-2026-34403, CVE-2026-44985, CVE-2026-74802, CVE-2026-33252
project: "Cross-site WebSocket hijacking / missing Origin checks: Mailpit, Next.js dev, nginx-ui, Dozzle, SiYuan, MCP Go SDK"
category: cross-product
published: 2026-01-10
severity: high
cvss: 8.7 (CVE-2026-44985); 7.1 (CVE-2026-74802, CVE-2026-33252); 6.5 (CVE-2026-22689); 5.5 (CVE-2026-34403); 2.3 (CVE-2026-27977)
affected: Mailpit < 1.28.2; Next.js 16.0.1-16.1.6 (dev); nginx-ui < 2.3.5; Dozzle < 10.5.2; SiYuan < 3.7.4; MCP Go SDK < 1.4.1
fixed: Mailpit 1.28.2; Next.js 16.1.7; nginx-ui 2.3.5; Dozzle 10.5.2; SiYuan 3.7.4; go-sdk 1.4.1
class: Cross-site WebSocket hijacking (CSWSH) / missing Origin validation
relevance: high
summary: "Many 2026 CSWSH bugs: upgraders accepting any Origin (or Origin: null), with cookie auth; Dozzle notes SameSite=Lax does not stop same-site sibling origins"
---

# Cross-site WebSocket hijacking and missing Origin checks (2026 cluster)

## What happened
2026 brought a steady run of CSWSH advisories, mostly gorilla/websocket upgraders with `CheckOrigin` returning true: Mailpit (CVE-2026-22689), nginx-ui (CVE-2026-34403), Dozzle exec/attach (CVE-2026-44985), SiYuan's network proxy (CVE-2026-74802). Next.js dev treated `Origin: null` as a bypass of its WebSocket cross-site protection (CVE-2026-27977). The MCP Go SDK accepted cross-site browser POSTs to its Streamable HTTP transport without an Origin check (CVE-2026-33252), the same class for non-WebSocket endpoints. The Dozzle advisory stresses that SameSite=Lax is site-scoped, so a sibling subdomain can still make a cookie-authenticated upgrade.

## Relevance to nauth
nauth authenticates WebSocket upgrades with the `__Host-nauth` cookie (SameSite=Lax per auth.rs) and, with `upstream.websockets` on, splices them to the upstream (proxy.rs); `Auth::forward` in src/gateway/auth.rs refuses a cookie-authenticated upgrade that `Sec-Fetch-Site` or `Origin` says came from another origin. Cross-site pages should not get the Lax cookie on a WebSocket handshake, but a page on a sibling subdomain (same site) will, which is why nauth requires `same-origin` and not `same-site`. Consider rejecting cookie-authenticated upgrades whose Origin is absent, `null` or not `site.origin` (bearer-token upgrades can be exempt), and test with a same-site attacker origin. The same reasoning applies to cookie-authenticated cross-site POSTs to MCP endpoints behind nauth.

## References
- https://github.com/axllent/mailpit/security/advisories/GHSA-524m-q5m7-79mm
- https://github.com/vercel/next.js/security/advisories/GHSA-jcc7-9wpm-mj36
- https://github.com/0xJacky/nginx-ui/security/advisories/GHSA-78mf-482w-62qj
- https://github.com/amir20/dozzle/security/advisories/GHSA-j643-x8pv-8m67
- https://github.com/siyuan-note/siyuan/security/advisories/GHSA-3cc2-h3v6-rqpq
- https://github.com/modelcontextprotocol/go-sdk/security/advisories/GHSA-89xv-2j6f-qhc8
