---
id: breakingwaf-2024
project: "CDN firewalls: Akamai, Cloudflare, Fastly, Imperva"
category: cross-product
published: 2024-12-03
severity: unknown
cvss: unknown
affected: origins that accept connections from everyone
fixed: unknown
class: origin reached through another account of the CDN
relevance: high
summary: "Scans of port 443 matched certificates to domains behind a CDN, and the origins accepted direct connections."
---

# breakingwaf-2024: Origins found by their certificates and reached directly

## What happened
Zafran scanned IPv4 for servers whose certificates name domains that are behind a CDN. Many answered a direct connection, which skips the CDN's firewall. The report recommends an address filter, a secret header or mTLS, and says that the first and last can be passed through another account.

Mechanism: A direct connection to the origin's address.

## Relevance to nauth
This applies to `behind_proxy = "cloudflare"` with no `proxy_addresses`. `Front::admits` then accepts every address that Cloudflare publishes, which all its customers share. Someone else's zone or Worker can reach nauth, past the firewall of the site's own account, and a Worker can choose the `CF-Connecting-IP` that nauth sends on. nauth's sign-in and its check of `Host` still apply, and nauth uses the address for nothing itself. The README and `known-security-issues.md` say so, and recommend Cloudflare Tunnel or a proxy that verifies a client certificate of the site's own. A direct connection from any other address gets a 403, except for a `GET` of the JWKS from the same machine. `CF-Worker`, which names the zone of a Worker, is removed by default: an entry in `upstream.allow_headers`, or `upstream.block_known_headers = false`, forwards it, unless `upstream.block_headers` names it. Checked by reading the code at commit 11a6420, not with a second Cloudflare account.

## References
- https://www.zafran.io/resources/breaking-waf-technical-analysis
