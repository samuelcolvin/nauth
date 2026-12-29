---
id: GHSA-25xg-rqq2-87gq
project: Logto
category: identity-proxy
published: 2026-11-09
severity: medium
cvss: 5.3
affected: ">= 1.23.1, <= 1.45.0"
fixed: "1.46.0"
class: input validation
relevance: low
summary: "Logto SAML authn endpoint processed XML that was not well formed because its validator could never report failure."
---

# GHSA-25xg-rqq2-87gq: SAML application authentication endpoint accepts XML that is not well-formed

## What happened
Logto registered an XML well-formedness check with samlify that was meant to reject bad AuthnRequests. The library it called returns an error object rather than throwing, and the wrapper only treated a thrown exception as failure, so the check always passed. Malformed XML was then processed as if it were valid.

## Relevance to nauth
nauth has no SAML or XML parsing. The general lesson, that a validator wrapper must check the return value and not only exceptions, applies to any check helper, but there is no matching code path.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-25xg-rqq2-87gq
