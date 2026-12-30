---
id: GO-2026-5982, GHSA-pqg7-v6wh-3pfp
project: TsDProxy
category: trusted-headers
published: 2026-07-14
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: wrong entry of a forwarded header read
relevance: high
summary: "The proxy removed its identity headers but not X-Forwarded-For or X-Real-IP, and SetXForwarded appends."
---

# GO-2026-5982: Go's SetXForwarded appended to the client's value

## What happened
The handler removed the client's copies of its identity headers and then called `SetXForwarded`, which adds to an `X-Forwarded-For` that is there. The backend received the client's value first, and `X-Real-IP` unchanged.

Mechanism: `X-Forwarded-For` or `X-Real-IP` from a Tailscale user.

## Relevance to nauth
With `behind_proxy = "x-forwarded-for"`, which needs `upstream.proxy_addresses`, `front::BehindProxy::client` takes the last address of the last `X-Forwarded-For` line. The application gets that one address, or the address of the connection if the header is missing or its last entry is not an address. An earlier address or line, `Forwarded` and `X_Forwarded_For` had no effect. This is right for a proxy that adds one address at the end. Google Cloud's Application Load Balancer adds the client's address and then its own: `"gcp-application-lb"` (commit f186396), which needs `proxy_addresses` too, takes the address before the last, and falls back to the address of the connection if the last line does not end with two addresses. An AWS Application Load Balancer in `preserve` mode adds nothing, so the application gets the last address that the client sent, if it is a valid one. `known-security-issues.md` says what a wrong setting does. `Front::admits` checks the peer first, so a client that connects directly cannot send the header, but a proxy can pass on what a client sent. `"x-forwarded-for"` was checked on a running nauth at commit 11a6420, and `"gcp-application-lb"` at f186396.

## References
- https://github.com/almeidapaulopt/tsdproxy/security/advisories/GHSA-pqg7-v6wh-3pfp
- https://github.com/almeidapaulopt/tsdproxy/commit/e8200b7947719e5e7fbbbdb9c34f459a4c285e77
- https://github.com/almeidapaulopt/tsdproxy
