---
id: ISTIO-SECURITY-2026-009 JWKS refresh (no CVE or GHSA)
project: Istio
category: proxy-webserver
published: 2026-11-06
severity: unknown
cvss: unknown
affected: 1.31.0 to 1.31.3, 1.30.0 to 1.30.7
fixed: 1.31.4, 1.30.8
class: JWKS validation
relevance: medium
summary: "istiod's background JWKS refresh cached fetched responses without checking they were valid JWKS, unlike the synchronous fetch path"
---

# ISTIO-SECURITY-2026-009 (JWKS resolver): JWKS background refresh cached unvalidated responses

## What happened
Bulletin ISTIO-SECURITY-2026-009 lists, without a CVE, GHSA or score, a fix to istiod's JWKS resolver: the periodic background refresh stored whatever it fetched without checking it was a valid JWKS, while the first synchronous fetch did check. An endpoint returning garbage on a later refresh could replace good keys in the cache. The fix applies the same validation on both paths.

## Relevance to nauth
nauth's src/gateway/login.rs GoogleKeys::find replaces its cached key list after any successful HTTP fetch that parses as JSON; a response without a keys array becomes an empty list (unwrap_or_default), which fails closed (unknown key) but evicts good keys for up to 60 s. Consider keeping the old keys when the new document has no usable keys.

## References
- https://istio.io/latest/news/security/istio-security-2026-009/
