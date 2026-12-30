---
id: GHSA-3cxv-w5ph-7p6h
project: Pangolin
category: identity
published: 2026-11-19
severity: high
cvss: unknown
affected: "< 1.27.0"
fixed: "1.27.0"
class: auth bypass
relevance: low
summary: "Hard-coded installer key lets anyone register a remote exit node and reach hybrid routes that skip org checks"
---

# GHSA-3cxv-w5ph-7p6h: Unauthenticated remote exit node registration (hard-coded installer key) grants access to hybrid API routes that do not check org linkage

## What happened

Pangolin's unauthenticated quick-start endpoint for remote exit nodes accepted a token derived from a constant in the public repo. The resulting node session passed middleware that only checked session validity, and several hybrid routes then issued resource sessions or read access tokens without checking linkage or the token secret.

## Relevance to nauth

nauth has no node registration or hybrid control plane, and its credentials are random secrets verified by HMAC (src/gateway/keys.rs, src/crypto.rs). Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-3cxv-w5ph-7p6h
