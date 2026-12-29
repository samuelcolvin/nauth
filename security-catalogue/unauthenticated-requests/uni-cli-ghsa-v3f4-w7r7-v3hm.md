---
id: GHSA-v3f4-w7r7-v3hm
project: Uni-CLI
category: unauthenticated-requests
published: 2026-06-19
severity: high
cvss: 8.6 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N
affected: "@zenalexa/unicli < 0.225.2"
fixed: "0.225.2"
class: missing header fails open
relevance: high
summary: "Uni-CLI's legacy JSON-RPC HTTP transport did not validate Origin, while its Streamable HTTP transport did."
---

# GHSA-v3f4-w7r7-v3hm: Legacy HTTP MCP transport routed requests before any Origin check

## What happened
Two HTTP transports existed, and only the Streamable HTTP one enforced an Origin policy. The legacy stateless path routed requests without it. A web page could send a CORS simple POST, such as text/plain, to the local /mcp endpoint and drive tools/call. The fix moved the Origin policy into a shared guard applied before routing.

Mechanism: Cross-origin POST to http://localhost/mcp with Content-Type: text/plain and a JSON-RPC body.

## Relevance to nauth
Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23. For a proxied request signed in by the session cookie, nauth refuses an unsafe method or a WebSocket upgrade when `Sec-Fetch-Site` or `Origin` says another origin, and lets it through when the request has neither header (`auth::from_another_origin`): a client that is not a browser sends neither. Sign-out and the consent form are stricter and refuse a request with neither. Open: a browser that sent the cookie on a cross-origin `POST` with neither header would get through. Current browsers send `Origin` on every cross-origin `POST` and WebSocket handshake, and `SameSite=Lax` already keeps the cookie off a cross-site `POST`, so this needs an old browser or an intermediary that removes both headers, on a sibling subdomain of the site.

## References
- https://github.com/advisories/GHSA-v3f4-w7r7-v3hm
- https://github.com/olo-dot-io/Uni-CLI/security/advisories/GHSA-v3f4-w7r7-v3hm
