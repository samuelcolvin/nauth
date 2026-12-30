---
id: GHSA-v6q2-c45v-8vx8
project: Pangolin
category: identity
published: 2026-11-16
severity: critical
cvss: 9.6
affected: ">= 1.19.0, < 1.26.0"
fixed: "1.26.0"
class: IDOR
relevance: low
summary: "Attaching another org's resource policy to one's own resource exposes and edits its email whitelist"
---

# GHSA-v6q2-c45v-8vx8: Attaching another org's resource policy allows reading and editing its email whitelist

## What happened

Pangolin's resource update looked up policies without an org check, and the raw TCP/UDP path did no check at all. An org admin could attach a foreign policy and then read and overwrite that org's email whitelist.

## Relevance to nauth

nauth has no per-tenant policies; signup modes and the domain list are global config in src/gateway/login.rs admit(). Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-v6q2-c45v-8vx8
