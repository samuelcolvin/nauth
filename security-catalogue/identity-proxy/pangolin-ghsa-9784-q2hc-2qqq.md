---
id: GHSA-9784-q2hc-2qqq
project: Pangolin
category: identity-proxy
published: 2026-11-19
severity: high
cvss: 8.7
affected: "< 1.27.0"
fixed: "1.27.0"
class: token leak
relevance: high
summary: "AI gateway forwards the caller's Cookie header, including dashboard session, to an attacker-configurable upstream"
---

# GHSA-9784-q2hc-2qqq: AI gateway forwards caller `Cookie` header to the configured upstream, enabling account takeover

## What happened

When proxying inference requests, Pangolin's AI gateway copied client headers to the provider minus a short hop-by-hop list that did not include Cookie. Users' dashboard session cookies were therefore sent to whatever upstream an attacker configured, enabling account takeover.

## Relevance to nauth

nauth's src/headers.rs to_upstream() calls strip_session_cookie(), removing every cookie whose name starts with __Host-nauth, and drops Authorization and the auth query parameter. Keep the strips_and_sets and cookie_only_session_removed_entirely tests, and check multiple Cookie headers and odd spacing are handled.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-9784-q2hc-2qqq
