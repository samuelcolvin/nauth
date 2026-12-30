---
id: GHSA-36ph-2f82-fmrj
project: Higress
category: mcp-gateway
published: 2026-11-06
severity: medium
cvss: unknown
affected: ">= 2.0.0, <= 2.2.3"
fixed: "2.2.4"
class: CORS origin validation bypass
relevance: low
summary: "CORS allow_origin_patterns were unanchored regexes, so attacker origins containing an allowed origin matched."
---

# GHSA-36ph-2f82-fmrj: CORS allow_origin_patterns origin-validation bypass via unanchored regular expression

## What happened
Each pattern was compiled without ^ and $ and matched anywhere in the Origin header, so https://example.com.attacker.tld matched a pattern for example.com.

## Relevance to nauth
nauth compares Origin exactly against site.origin in same_origin() (src/gateway/login.rs). Keep exact comparisons; no action needed.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-36ph-2f82-fmrj
