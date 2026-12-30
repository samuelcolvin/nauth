---
id: GHSA-vg67-6p2g-mfhc
project: authlib
category: python-web
published: 2026-12-02
severity: high
cvss: 7.7
affected: ">= 0.13, < 1.9.11"
fixed: "1.9.11"
class: "XSS (javascript: URLs in registration)"
relevance: medium
summary: "Dynamic client registration accepts javascript: URLs in client_uri, tos_uri and policy_uri"
---

# GHSA-vg67-6p2g-mfhc: Dynamic client registration accepts javascript: URLs in client_uri, tos_uri and policy_uri

## What happened
Dynamic client registration accepted javascript: URLs for client_uri, tos_uri and policy_uri, which could run script when rendered as links on consent pages.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure. nauth's consent page shows client_name and the redirect host (src/gateway/oauth.rs, src/pages/consent.html); any client-provided URL it renders must be scheme-checked.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-vg67-6p2g-mfhc
