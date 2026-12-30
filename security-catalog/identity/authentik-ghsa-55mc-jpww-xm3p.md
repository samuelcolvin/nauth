---
id: GHSA-55mc-jpww-xm3p
project: authentik
category: identity
published: 2026-11-25
severity: critical
cvss: 9.1
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: auth bypass
relevance: high
summary: "In authentik nginx forward-auth mode, nginx and the outpost resolved paths differently, so a crafted path could claim the outpost internal-endpoint exemption."
---

# GHSA-55mc-jpww-xm3p: Unauthenticated Access via Path Normalization Differential in Nginx Forward-Auth Mode

## What happened
The outpost exempts its own internal endpoints from authentication. Because nginx and the outpost normalized the request path differently, a request could look like an outpost path to the outpost but be served as a protected resource by nginx, granting anonymous read and write access.

## Relevance to nauth
This is the normalization-differential class nauth was designed against: src/path.rs check refuses dot segments, empty segments, encoded slash/dot/backslash and backslashes instead of normalizing, and src/server.rs route uses the same raw path for is_reserved and for forwarding. nauth is itself the proxy, so there is no second parser in front; keep the test agrees_with_url_crate and make sure the path forwarded (src/gateway/proxy.rs) is byte-identical to the one checked.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-55mc-jpww-xm3p
