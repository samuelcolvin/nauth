---
id: GHSA-hhqp-vx7f-5c6m
project: oauth2-proxy
category: identity
published: 2026-10-01
severity: medium
cvss: 6
affected: ">= 7.3.0"
fixed: "> v7.15.4"
class: token leak
relevance: high
summary: "oauth2-proxy logged the complete HTTP request, including cookies and Authorization headers, when an OAuth callback had a bad CSRF cookie."
---

# GHSA-hhqp-vx7f-5c6m: Credential disclosure through OAuth callback error logging

## What happened
When an OAuth callback arrived with a missing, expired or invalid CSRF cookie, oauth2-proxy logged the whole request for diagnostics. That included session cookies, other cookies and any Authorization header, so anyone with log access could replay credentials. Standard logging is on by default.

## Relevance to nauth
nauth's callback in src/gateway/login.rs logs only the provider slug and an error string on failure, and refuses bad state with a generic page; it does not log the request or its headers. The request span in src/server.rs records `url.path` only, not the query (where `?auth=` links live), headers or cookies; keep it that way if more span fields are added.

## References
- https://github.com/oauth2-proxy/oauth2-proxy/security/advisories/GHSA-hhqp-vx7f-5c6m
