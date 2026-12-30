---
id: GHSA-9j7f-vqr7-2w32
project: Logto
category: identity
published: 2026-12-07
severity: high
cvss: 7.5
affected: ">= 1.24.0, <= 1.46.0"
fixed: "1.47.0"
class: DoS
relevance: low
summary: "A small unauthenticated SAML AuthnRequest could make Logto spend quadratic time in XPath parsing and stop answering requests."
---

# GHSA-9j7f-vqr7-2w32: A small unauthenticated SAML request can block the Logto server

## What happened
Logto passed the SAMLRequest from public endpoints to samlify with no limit on size or structure. samlify inflated redirect-binding requests without an output cap and then used XPath to read fields, which took time quadratic in the number of elements or attributes. A request of a few hundred bytes could block the server for many seconds before any signature check.

## Relevance to nauth
nauth has no SAML or XML. The class, expensive parsing on pre-auth endpoints, applies to its own public handlers (src/gateway/oauth.rs register/token, src/gateway/login.rs callback), which parse small JSON or form bodies; keep their size limits.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-9j7f-vqr7-2w32
