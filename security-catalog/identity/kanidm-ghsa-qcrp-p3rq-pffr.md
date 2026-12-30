---
id: GHSA-qcrp-p3rq-pffr
project: Kanidm
category: identity
published: 2026-06-23
severity: high
cvss: 7.5
affected: "<= 1.10.3"
fixed: unknown
class: DoS
relevance: low
summary: "A deeply nested LDAP filter overflowed kanidm's BER decoder stack and aborted the process before bind"
---

# GHSA-qcrp-p3rq-pffr: Anonymous nested LDAP filter stack overflow aborts kanidmd process

## What happened
Kanidm's LDAP listener decoded each request with the lber BER parser, whose recursive descent has no depth limit, before any bind or filter-depth check ran. One anonymous SearchRequest with a few thousand nested AND tags overflowed the stack and aborted kanidmd, taking HTTPS and OIDC down with it. It only applies when the LDAP interface is enabled.

## Relevance to nauth
nauth has no LDAP. The pre-auth recursion concern applies to any JSON or filter parsing on unauthenticated endpoints, such as DCR registration bodies in src/gateway/oauth.rs; serde_json has a default recursion limit, which covers those.

## References
- https://github.com/kanidm/kanidm/security/advisories/GHSA-qcrp-p3rq-pffr
