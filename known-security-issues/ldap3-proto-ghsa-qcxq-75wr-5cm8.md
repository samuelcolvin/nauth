---
id: GHSA-qcxq-75wr-5cm8
project: ldap3_proto (used by lldap and kanidm)
category: identity-proxy
published: 2026-05-06
severity: high
cvss: 8.7 (CVSS v4)
affected: < 0.7.1
fixed: 0.7.1
class: DoS
relevance: low
summary: "ldap3_proto did not limit LDAP filter nesting depth, so a deeply nested query exhausted the stack in both the PEG and ASN.1 parsers."
---

# GHSA-qcxq-75wr-5cm8: LDAP filter stack exhaustion in ldap3_proto

## What happened
The ldap3_proto crate parses LDAP search filters in two forms, text (PEG) and ASN.1. Neither parser limited nesting depth, so a deeply nested filter could recurse until the stack overflowed and abort the process. LDAP servers built on the crate, such as LLDAP and Kanidm, could be taken down this way. Fixed in 0.7.1; the advisory points to the related SCIM filter issue GHSA-r5fr-9gmv-jggh.

## Relevance to nauth
nauth has no LDAP. The same class could apply to filter parsers, but src/scim.rs parse_filter() accepts only a single simple userName eq expression and is not recursive, so nauth is not exposed to nesting-depth exhaustion there.

## References
- https://github.com/advisories/GHSA-qcxq-75wr-5cm8
- https://github.com/kanidm/ldap3/security/advisories/GHSA-qcxq-75wr-5cm8
