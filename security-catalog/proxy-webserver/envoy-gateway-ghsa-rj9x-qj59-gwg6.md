---
id: GHSA-rj9x-qj59-gwg6
project: Envoy Gateway
category: proxy-webserver
published: 2026-12-16
severity: high
cvss: 8.9
affected: ">= 1.4.0, < 1.9.5; >= 1.10.0, < 1.10.1"
fixed: 1.9.5, 1.10.1
class: SSRF
relevance: medium
summary: "DynamicResolver backends applied the host allowlist before DNS resolution, so a name resolving to loopback or cloud metadata reached the Envoy admin API or IMDS"
---

# GHSA-rj9x-qj59-gwg6: DynamicResolver backend routes to loopback and cloud IMDS

## What happened
With the Backend extension, a route backed by a DynamicResolver forwarded requests to whatever the Host header (or a host rewrite) resolved to. The target allowlist was checked against the name before DNS resolution, so a DNS name resolving to 127.0.0.1 or a cloud metadata address got through. Targets included the Envoy admin API, whose config_dump leaks secrets, and instance metadata services.

## Relevance to nauth
nauth forwards only to its configured upstream (src/gateway/proxy.rs, src/upstream.rs) and never resolves client-supplied hosts, so this does not apply as is. The check-the-name-then-resolve gap is the thing to avoid if nauth ever gains multiple or dynamic upstreams.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-rj9x-qj59-gwg6
