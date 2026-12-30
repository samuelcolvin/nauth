---
id: cloudflare-workers-origin-bypass-2026
project: Cloudflare Workers
category: trusted-headers
published: 2026-12-16
severity: unknown
cvss: unknown
affected: origins that check only Cloudflare's addresses
fixed: unknown
class: origin reached through another account of the CDN
relevance: high
summary: "A Worker in any free account reaches the origin from Cloudflare's addresses, past the zone's firewall."
---

# cloudflare-workers-origin-bypass-2026: A Worker of another account reaches the origin

## What happened
A Worker fetches a host name that resolves to the victim's origin. The request comes from Cloudflare's shared addresses, and the victim's zone, with its firewall and rate limits, is not involved. A Worker that calls the public host name has one fixed client address, 2a06:98c0:3600::103. Cloudflare documents that a Worker can set `CF-Connecting-IP` when the destination is not on Cloudflare.

Mechanism: `fetch` in a Worker, with `CF-Connecting-IP` of its choice when the destination is not on Cloudflare.

## Relevance to nauth
This applies to `behind_proxy = "cloudflare"` with no `proxy_addresses`. `Front::admits` then accepts every address that Cloudflare publishes, which all its customers share. Someone else's zone or Worker can reach nauth, past the firewall of the site's own account, and a Worker can choose the `CF-Connecting-IP` that nauth sends on. nauth's sign-in and its check of `Host` still apply, and nauth uses the address for nothing itself. The README and `known-security-issues.md` say so, and recommend Cloudflare Tunnel or a proxy that verifies a client certificate of the site's own. A direct connection from any other address gets a 403, except for a `GET` of the JWKS from the same machine. `CF-Worker`, which names the zone of a Worker, is removed by default: an entry in `upstream.allow_headers`, or `upstream.block_known_headers = false`, forwards it, unless `upstream.block_headers` names it. Checked by reading the code at commit 11a6420, not with a second Cloudflare account.

## References
- https://andreafortuna.org/2026/12/16/cloudflare-workers-waf-bypass/
- https://developers.cloudflare.com/fundamentals/reference/http-headers/
