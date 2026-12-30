---
id: certitude-cloudflare-to-bypass-cloudflare-2023
project: Cloudflare (shared addresses and certificate)
category: trusted-headers
published: 2023-09-28
severity: high
cvss: unknown
affected: origins that check only Cloudflare's addresses or its shared client certificate
fixed: unknown
class: origin reached through another account of the CDN
relevance: high
summary: "Another customer's zone, pointed at the origin, passes the address check and the shared certificate check."
---

# certitude-cloudflare-to-bypass-cloudflare-2023: Another Cloudflare account reaches the origin

## What happened
Researchers at Certitude added a domain to their own Cloudflare account, pointed it at the victim's server and turned its protections off. The requests came from Cloudflare's addresses, with the client certificate that all customers share, so both checks passed. Cloudflare raised the severity to high after publication.

Mechanism: A DNS record of the attacker's own zone with the origin's address.

## Relevance to nauth
This applies to `behind_proxy = "cloudflare"` with no `proxy_addresses`. `Front::admits` then accepts every address that Cloudflare publishes, which all its customers share. Someone else's zone or Worker can reach nauth, past the firewall of the site's own account, and a Worker can choose the `CF-Connecting-IP` that nauth sends on. nauth's sign-in and its check of `Host` still apply, and nauth uses the address for nothing itself. The README and `known-security-issues.md` say so, and recommend Cloudflare Tunnel or a proxy that verifies a client certificate of the site's own. A direct connection from any other address gets a 403, except for a `GET` of the JWKS from the same machine. `CF-Worker`, which names the zone of a Worker, is removed by default: an entry in `upstream.allow_headers`, or `upstream.block_known_headers = false`, forwards it, unless `upstream.block_headers` names it. Checked by reading the code at commit 11a6420, not with a second Cloudflare account.

## References
- https://certitude.consulting/blog/en/using-cloudflare-to-bypass-cloudflare/
