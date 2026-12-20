---
id: GHSA-wggr-xpvg-397w
project: traefik
category: proxy-webserver
published: 2026-12-09
severity: high
cvss: 7
affected: v2 >= v2.11.46, <= v2.11.64; v3 >= v3.7.1, <= v3.7.20; v3 >= v3.8.0-rc.1, <= v3.8.0
fixed: v2.11.65, v3.7.21, v3.8.1
class: authorization bypass (config decoding)
relevance: low
summary: "crossProviderNamespaces: [] (documented deny-all) is decoded as unset and allows every cross-provider reference"
---

# GHSA-wggr-xpvg-397w: Kubernetes providers: crossProviderNamespaces: [], documented as deny-all, is decoded as unset and allows every cross-provider reference

## What happened
The documentation said an empty crossProviderNamespaces list rejects all cross-provider references, but the file, flag and environment loaders decoded an empty list as an unset option, which means allow all. Nothing was logged. A user able to create routes or Ingresses in an excluded namespace could bind internal services such as api@internal and other providers' middlewares, TLS options and transports.

## Relevance to nauth
Kubernetes control-plane issue with no direct analogue. The general point (an empty list and an absent list must not be confused when one means deny-all) is worth a glance in src/config.rs for list-valued settings such as public_paths and allowed users.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-wggr-xpvg-397w
- https://github.com/advisories/GHSA-wggr-xpvg-397w
- https://github.com/traefik/traefik/releases/tag/v2.11.65
- https://github.com/traefik/traefik/releases/tag/v3.7.21
- https://github.com/traefik/traefik/releases/tag/v3.8.1
