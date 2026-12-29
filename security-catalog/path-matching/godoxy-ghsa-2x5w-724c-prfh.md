---
id: GHSA-2x5w-724c-prfh
project: GoDoxy
category: path-matching
published: 2026-12-27
severity: medium
cvss: 5.9 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N
affected: github.com/yusing/godoxy >= 0.30.1, <= 0.36.0
fixed: "0.36.1"
class: ambiguous path in middleware exemption
relevance: medium
summary: "GoDoxy's path-based middleware exemptions could fire for a path the upstream read differently, skipping access-control middleware."
---

# GHSA-2x5w-724c-prfh: Ambiguous path in middleware exemption in GoDoxy

## What happened
A path-based exemption skips middleware for matching requests. When GoDoxy and the upstream server interpret a path differently, the exemption applies to a request for a protected resource. Both positive and negated path predicates are affected. Version 0.36.1 requires canonical paths for exemptions.

Path form: A path that GoDoxy and the upstream interpret differently triggers a path-based middleware exemption; the advisory text read does not give the exact form and says the fix requires canonical paths.

## Relevance to nauth
nauth never rewrites a path. `path::check` accepts the path as it is or answers 400, `site.access` (the `access-rules` branch (pull request 34)) is matched on that same string, and that string is forwarded. There is no prefix to strip, no base path and no rewrite step, so nauth has no second form of the path to check. What is left is the upstream reading the forwarded path differently. The `auth:` matcher allows for letter case, percent-encoding, `;params`, an encoded `?` or `#`, and spaces and dots at the end of a segment, and `known-security-issues.md` lists what it does not allow for.

## References
- https://github.com/yusing/godoxy/security/advisories/GHSA-2x5w-724c-prfh
