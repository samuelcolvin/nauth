---
id: GHSA-2pm5-6m23-h692
project: Kanidm
category: identity-proxy
published: 2026-08-02
severity: high
cvss: unknown
affected: HEAD of master (after the 2026-04-30 depth-limit fix)
fixed: unknown
class: DoS
relevance: medium
summary: "kanidm's SCIM filter depth limit ran after recursion, so nested parentheses still crashed the process unauthenticated"
---

# GHSA-2pm5-6m23-h692: Unauthenticated stack-overflow crash of kanidmd via the SCIM filter parser 

## What happened
The fix for the earlier SCIM filter crash added a maximum depth of 128, but the check ran after each nested rule had been entered, so it limited the accepted tree rather than the recursion. A request of around 10 KB still exhausted the default 2 MiB worker stack and aborted kanidmd, taking down all its services. Parsing still happened in the query extractor before authentication.

## Relevance to nauth
nauth's SCIM filter parser in src/scim.rs parse_filter() is non-recursive and handles only one flat comparison, so it is not exposed. Any future grammar for SCIM filters, or other recursive parsing of pre-auth input, needs a depth bound enforced before descending.

## References
- https://github.com/kanidm/kanidm/security/advisories/GHSA-2pm5-6m23-h692
