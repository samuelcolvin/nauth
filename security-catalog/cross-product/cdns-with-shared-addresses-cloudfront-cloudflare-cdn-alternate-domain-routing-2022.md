---
id: cdn-alternate-domain-routing-2022
project: "CDNs with shared addresses: CloudFront, Cloudflare"
category: cross-product
published: 2022-05-19
severity: unknown
cvss: unknown
affected: origins that check only the CDN's addresses
fixed: unknown
class: origin reached through another account of the CDN
relevance: high
summary: "All customers of a CDN share its addresses, so an allowlist of them admits another customer's account."
---

# cdn-alternate-domain-routing-2022: Another account of the same CDN

## What happened
An attacker makes an account at the same CDN, sets the target's server as the origin and turns the security features off. The features apply only to requests through the intended account. The article shows it for CloudFront and says that it can happen at any CDN with shared addresses.

Mechanism: A distribution of the attacker's own, with the target as its origin.

## Relevance to nauth
This applies to `behind_proxy = "cloudflare"` with no `proxy_addresses`. `Front::admits` then accepts every address that Cloudflare publishes, which all its customers share. Someone else's zone or Worker can reach nauth, past the firewall of the site's own account, and a Worker can choose the `CF-Connecting-IP` that nauth sends on. nauth's sign-in and its check of `Host` still apply, and nauth uses the address for nothing itself. The README and `known-security-issues.md` say so, and recommend Cloudflare Tunnel or a proxy that verifies a client certificate of the site's own. A direct connection from any other address gets a 403, except for a `GET` of the JWKS from the same machine. `CF-Worker`, which names the zone of a Worker, is removed by default: an entry in `upstream.allow_headers`, or `upstream.block_known_headers = false`, forwards it, unless `upstream.block_headers` names it. Checked by reading the code at commit 11a6420, not with a second Cloudflare account.

## References
- https://blog.apnic.net/2022/05/19/bypassing-cdn-wafs-with-alternate-domain-routing/
