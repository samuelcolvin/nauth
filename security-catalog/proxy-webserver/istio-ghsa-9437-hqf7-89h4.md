---
id: GHSA-9437-hqf7-89h4
project: Istio
category: proxy-webserver
published: 2026-12-17
severity: high
cvss: 8.6
affected: ">= 1.32.0, < 1.32.2; >= 1.31.0, < 1.31.6; >= 1.30.0, < 1.30.10"
fixed: 1.32.2, 1.31.6, 1.30.10
class: DoS (memory exhaustion)
relevance: low
summary: "istiod kept a per-ISTIO_VERSION client counter for every client-supplied version string and never freed it, so repeated xDS connections with unique large values exhausted memory"
---

# GHSA-9437-hqf7-89h4: istiod memory exhaustion (DoS) via client-supplied ISTIO_VERSION values on xDS connections

## What happened
istiod counted connected xDS clients per ISTIO_VERSION value taken from client-supplied node metadata and never released entries when connections closed. Repeatedly opening streams with distinct large values grew memory until istiod was OOM-killed. The plaintext xDS port 15010 needs no authentication, so any workload that could reach istiod could do this.

## Relevance to nauth
Control-plane bug. The analogous nauth risk is metrics or maps keyed by client-supplied strings (paths, user agents, header values) in src/telemetry.rs or src/server.rs; nauth records the path in span names but does not keep unbounded per-value state that I found. Low relevance.

## References
- https://github.com/istio/istio/security/advisories/GHSA-9437-hqf7-89h4
- https://istio.io/latest/news/security/istio-security-2026-011/
