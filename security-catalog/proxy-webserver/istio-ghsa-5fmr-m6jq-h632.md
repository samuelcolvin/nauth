---
id: GHSA-5fmr-m6jq-h632
project: Istio
category: proxy-webserver
published: 2026-12-17
severity: medium
cvss: 6.3
affected: ">= 1.30.0, < 1.30.10; >= 1.31.0, < 1.31.6; >= 1.32.0, < 1.32.2"
fixed: 1.30.10, 1.31.6, 1.32.2
class: identity spoofing / secret disclosure
relevance: low
summary: "Earlier CLUSTER_ID fix only applied to JWT-authenticated xDS callers, so certificate/XFCC/OIDC-authenticated proxies could still claim another cluster and get its SDS secrets"
---

# GHSA-5fmr-m6jq-h632: In multicluster installations a proxy can claim another cluster's CLUSTER_ID and receive its secrets over SDS

## What happened
The fix for GHSA-gf6w-6mxv-5fj4 compared the claimed CLUSTER_ID with the authenticated cluster only when istiod had authenticated the xDS caller with a JWT. Callers authenticated by client certificate, XFCC header or OIDC never set an authenticated cluster, so the check returned early. A workload with a valid certificate from its own cluster could claim another cluster in its node metadata and receive that cluster's kubernetes:// secrets over SDS.

## Relevance to nauth
This is a multicluster control-plane bug, but the pattern applies: a client-supplied identity field used for authorization without being bound to the authenticated credential, with the check skipped on some authentication paths. In nauth, src/gateway/auth.rs and src/server.rs derive identity only from a verified session cookie, key or OAuth token, not from client-supplied headers. Low relevance.

## References
- https://github.com/istio/istio/security/advisories/GHSA-5fmr-m6jq-h632
- https://istio.io/latest/news/security/istio-security-2026-011/
