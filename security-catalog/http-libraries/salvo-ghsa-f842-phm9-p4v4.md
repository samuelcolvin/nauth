---
id: GHSA-f842-phm9-p4v4, CVE-2026-33242
project: salvo
category: http-libraries
published: 2026-03-19
severity: high
cvss: 7.5
affected: ">=0.39.0, <0.89.3"
fixed: "0.89.3"
class: authentication / authorization bypass
relevance: low
summary: "salvo: Salvo has a Path Traversal in salvo-proxy::encode_url_path allows API Gateway Bypass (CVE-2026-33242); fixed in 0.89.3"
---

# GHSA-f842-phm9-p4v4: Salvo has a Path Traversal in salvo-proxy::encode_url_path allows API Gateway Bypass

## What happened
The salvo crate was found to have this flaw: salvo has a Path Traversal in salvo-proxy::encode_url_path allows API Gateway Bypass. Affected versions: >=0.39.0, <0.89.3; fixed in 0.89.3. Flaws of this kind can let an attacker skip an authentication or authorization step, or leak credentials to the wrong party.

## Relevance to nauth
nauth is an authentication proxy, so auth-bypass classes in other HTTP stacks are useful review prompts, but it shares no code with this project.

## References
- https://github.com/advisories/GHSA-f842-phm9-p4v4
- https://github.com/salvo-rs/salvo/security/advisories/GHSA-f842-phm9-p4v4
- https://nvd.nist.gov/vuln/detail/CVE-2026-33242
- https://github.com/salvo-rs/salvo/commit/7bac30e6960355c58e358e402072d4a3e5c4e1bb#diff-e319bf7afcb577f7e9f4fb767005072f6335d23f306dd52e8c94f3d222610d02R20
- https://github.com/salvo-rs/salvo
- https://osv.dev/vulnerability/GHSA-f842-phm9-p4v4
