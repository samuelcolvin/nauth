---
id: GHSA-5wr4-942j-h43m
project: Logto
category: identity
published: 2026-09-01
severity: high
cvss: unknown
affected: "<= 1.42.0"
fixed: "1.43.0"
class: DoS
relevance: low
summary: "Logto JWT customizer scripts ran in node:vm with no effective timeout, letting a tenant script hang the shared process."
---

# GHSA-5wr4-942j-h43m: JWT Customizer node:vm execution has no effective timeout, allowing full-process or tenant-wide DoS

## What happened
Logto lets tenants supply a script that customizes JWT claims, run in a local node:vm context. The first evaluation, which runs the script's top-level code, had no timeout, and the later timeout did not cover the async work. A script with an endless loop could therefore block the process and every tenant on it.

## Relevance to nauth
nauth has no scripting or templating of tokens; the upstream JWT claims are fixed in src/gateway/identity.rs. Does not apply.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-5wr4-942j-h43m
