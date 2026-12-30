---
id: GHSA-r4cv-3m8p-43j8
project: Janssen Project
category: identity
published: 2026-07-30
severity: high
cvss: 8.6
affected: "< 2.3.0"
fixed: ">= 2.3.0"
class: SSRF
relevance: low
summary: "Janssen's private-address filter missed IPv6 NAT64, 6to4 and Teredo forms that embed private IPv4 addresses"
---

# GHSA-r4cv-3m8p-43j8: SSRF protection bypass via IPv6 transition addresses (NAT64 / 6to4 / Teredo) in sector_identifier_uri and client_id URL validation

## What happened
Janssen added a private-address filter for sector_identifier_uri and client_id metadata URLs, built from Java's InetAddress helpers plus a ULA check. It did not recognize IPv6 transition addresses that carry an IPv4 address inside, so a URL resolving to a NAT64 or 6to4 form of 169.254.169.254 or 10.x got past the filter.

## Relevance to nauth
nauth makes no outbound requests to client-supplied URLs (DCR in src/gateway/oauth.rs stores metadata only), so there is no SSRF filter to bypass. Relevant only if client metadata fetching is ever added.

## References
- https://github.com/JanssenProject/jans/security/advisories/GHSA-r4cv-3m8p-43j8
