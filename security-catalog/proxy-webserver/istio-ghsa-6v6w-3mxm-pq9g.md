---
id: GHSA-6v6w-3mxm-pq9g
project: Istio
category: proxy-webserver
published: 2026-12-17
severity: medium
cvss: 6.8
affected: ">= 1.30.0, < 1.30.10; >= 1.31.0, < 1.31.6; >= 1.32.0, < 1.32.2"
fixed: 1.30.10, 1.31.6, 1.32.2
class: fail-open policy
relevance: medium
summary: "In ambient mode, PeerAuthentication and AuthorizationPolicy written with selector: {} were accepted but never enforced, so STRICT mTLS and authorization rules silently failed open"
---

# GHSA-6v6w-3mxm-pq9g: Ambient PeerAuthentication and AuthorizationPolicy with an empty selector silently not enforced (fail open)

## What happened
In ambient mode istiod read a policy whose selector was present but empty (selector: {} or matchLabels: {}) as a workload-selector policy matching no workload, not as a namespace-wide or mesh-wide policy. Validation accepted it with at most a warning and ztunnel never enforced it. A related PeerAuthentication conversion bug dropped an inherited mesh-wide STRICT mode in some combinations. In every case the policy failed open without any error.

## Relevance to nauth
nauth has no policy CRDs, but the lesson applies to its config parsing (src/config.rs): an empty or partly specified setting (e.g. empty signup domains, link methods, or a provider block) should either be rejected at load or mean the most restrictive thing, never "match nothing, so allow everything". auth.rs Token::allows treats an empty methods list as GET/HEAD only, which fails closed.

## References
- https://github.com/istio/istio/security/advisories/GHSA-6v6w-3mxm-pq9g
- https://istio.io/latest/news/security/istio-security-2026-011/
