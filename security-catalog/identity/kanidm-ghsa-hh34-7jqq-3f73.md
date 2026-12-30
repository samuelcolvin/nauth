---
id: GHSA-hh34-7jqq-3f73
project: Kanidm
category: identity
published: 2026-06-23
severity: low
cvss: unknown
affected: "1.10.3"
fixed: unknown
class: OAuth hardening
relevance: medium
summary: "An OAuch scan of kanidm flagged reusable authorization codes, short PKCE verifiers, missing framing and Referer protections"
---

# GHSA-hh34-7jqq-3f73: OAuth 2.0 Analysis with Oauch

## What happened
A user ran the OAuch OAuth test suite against kanidm 1.10.3 and reported several findings. Authorization codes were not invalidated after first use, PKCE verifiers shorter than the RFC 7636 minimum were accepted, the authorization page could be framed, and the Referer header was not suppressed. Each is a hardening gap rather than a direct exploit.

## Relevance to nauth
Each item maps to nauth's authorization server in src/gateway/oauth.rs: codes are consumed via use_once(), the token endpoint rejects verifiers outside 43 to 128 characters, src/pages.rs sets frame-ancestors none in its CSP, and pages send Referrer-Policy no-referrer. nauth appears to cover all four; this is a useful checklist for regression tests.

## References
- https://github.com/kanidm/kanidm/security/advisories/GHSA-hh34-7jqq-3f73
